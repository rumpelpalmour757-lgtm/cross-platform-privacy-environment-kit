"""Recovery policy regression tests. No changes to user processes or networking."""
import itertools
from contextlib import redirect_stdout, nullcontext
import io
from pathlib import Path
import shutil
import subprocess
import sys
from unittest import TestCase, skipUnless
from unittest.mock import patch

import v2rayn_recovery as rec


def sample(**overrides):
    return dict({'sessionApps':[81], 'sessionCores':[82], 'apps':[{'name':'v2rayn'},{'name':'sing-box'}],
                 'proxy':'off','cards':[{'id':1,'kind':'physical','state':'Up'},
                                        {'id':7,'kind':'tun','state':'Up','target':True}],
                 'routes':[{'id':1,'route':'v4'},{'id':7,'route':'lo4'},{'id':7,'route':'hi4'}]}, **overrides)


def prime():
    p = rec.RecoveryPolicy(81)
    for n in (0,4,8):
        assert p.observe(n,sample()) == 'wait'
    return p


class RecoveryTests(TestCase):
    def test_status_from_raw_sample_and_live_reading_agree_without_resampling(self):
        policy = prime()
        for data in (sample(), sample(routes=None), sample(routes=[]), sample(sessionCores=[])):
            reading = policy._reading(data, policy.pid)
            with redirect_stdout(io.StringIO()) as expected:
                prior = rec._show_status(policy, data, None)
            with patch.object(policy, '_reading', side_effect=AssertionError('duplicate observation')), \
                    redirect_stdout(io.StringIO()) as actual:
                current = rec._show_status(policy, data, None, reading=reading)
                self.assertEqual(rec._show_status(policy, data, current, reading=reading), current)
            self.assertEqual(prior, (reading[0], True, frozenset()))
            self.assertEqual(prior, current)
            self.assertIn(rec.STATUS[reading[0]], expected.getvalue())
            self.assertEqual(actual.getvalue(), expected.getvalue())

    def test_not_all_stalls_are_tunnel_loss(self):
        self.assertEqual(rec.classify(sample()),'ready')
        self.assertEqual(rec.classify(sample(proxy='missing')),'proxy')
        self.assertEqual(rec.classify(sample(routes=[])),'uplink')
        self.assertEqual(rec.classify(sample(sessionCores=[])),'core')
        self.assertEqual(rec.classify(sample(cards=sample()['cards'][:1])),'tunnel')
        self.assertEqual(rec.classify(sample(routes=sample()['routes'][:2])),'route')
        self.assertEqual(rec.classify(sample(routes=None)),'unknown')
        self.assertEqual(rec.classify(sample(sessionApps=[81,99])),'client')
        self.assertEqual(rec.classify(sample(apps=[dict(name='clash-verge')])),'multiple')
        x = sample()
        x['cards'][1]['target']=False
        self.assertEqual(rec.classify(x),'multiple')

    def test_two_unrelated_adapters_under_one_index_do_not_hide_the_tunnel(self):
        # Recorded on a cloud machine: index 10 twice, no route on it, the tunnel is 7 here.
        pair = [dict(id=10,kind='other',state='Up',target=False,virtualUplink=v) for v in (True,False)]
        for order in itertools.permutations(sample()['cards']+pair):
            self.assertEqual(rec.classify(sample(cards=list(order))),'ready')
        for state in ('Disconnected','Up'):
            self.assertEqual(rec.classify(sample(cards=sample()['cards']+[pair[0],dict(pair[1],kind='physical',state=state)])),'ready')

    def test_a_shared_index_that_matters_is_called_unclear_and_two_tunnels_several(self):
        cards, other = sample()['cards'], dict(id=10,kind='other',state='Up',target=False)
        foreign = dict(id=9,kind='tun',state='Up',target=False)
        routed = sample()['routes']+[dict(id=10,route='v4')]
        for rows,routes,want in (
                (cards+[dict(cards[1],target=False)],None,'cards'),  # Is 7 the tunnel or not?
                (cards+[dict(other,id=7)],None,'cards'),
                (cards+[dict(cards[1],state='Disconnected')],None,'cards'),
                (cards+[dict(other,id=1)],None,'cards'),             # The way out of this computer.
                (cards+[other,other],routed,'cards'),
                (cards+[dict(other,id=2**32)],None,'cards'),
                (cards+[foreign],None,'multiple'),
                (cards+[dict(foreign,target=True)],None,'multiple'),
                (cards+[dict(other,id=1),foreign],None,'multiple'),  # Unclear elsewhere, still a rival.
                (cards+[other],routed,'multiple')):
            with self.subTest(rows=rows,want=want):
                data = sample(cards=rows,**({'routes':routes} if routes else {}))
                self.assertEqual(rec.classify(data),want)
                policy = rec.RecoveryPolicy(1)
                policy.armed = True
                policy._transition(0,want,None,False)
                self.assertFalse(policy.armed)
        self.assertNotEqual(rec.STATUS['cards'],rec.STATUS['multiple'])

    def test_two_route_halves_must_match_one_card(self):
        x = sample()
        x['routes'][2]['id']=1
        self.assertEqual(rec.classify(x),'route')
        x['routes'] = [{'id':1,'route':'v4'},{'id':7,'route':'v4'}]
        self.assertEqual(rec.classify(x),'ready')

    def test_requires_baseline_and_no_repeated_restart(self):
        fault = sample(sessionCores=[])
        p = rec.RecoveryPolicy(81)
        for n in range(0,50,5):
            self.assertEqual(p.observe(n,fault),'wait')
        p = prime()
        self.assertTrue(p.armed)
        self.assertEqual([p.observe(n,fault) for n in (12,16,20,24,28,32)],['wait']*5+['confirm'])
        self.assertEqual(p.observe(33,fault,confirmed=True),'request')
        for n in range(36,600,4):
            self.assertEqual(p.observe(n,fault),'wait')
        self.assertEqual(p.attempts,1)

    def test_short_blip_and_wake_restart_the_clock(self):
        fault = sample(cards=sample()['cards'][:1])
        p = prime()
        self.assertEqual([p.observe(n,fault) for n in (12,16,20)],['wait']*3)
        self.assertEqual(p.observe(24,sample()),'wait')
        self.assertEqual([p.observe(n,fault) for n in (28,36,920,930,935)],['wait']*5)
        self.assertEqual(p.observe(940,fault),'confirm')
        self.assertEqual(p.observe(970,fault,confirmed=True),'wait')
        self.assertEqual(p.attempts,0)

    def test_cancelled_confirmation_does_not_consume_retry_or_start_cooldown(self):
        fault = sample(sessionCores=[])
        p = prime()
        for n in range(12,32,4):
            self.assertEqual(p.observe(n,fault),'wait')
        self.assertEqual(p.observe(32,fault),'confirm')
        self.assertEqual(p.observe(33,sample(),confirmed=True),'wait')
        self.assertEqual((p.attempts,p.last_attempt,p.bad_since,p.armed),(0,None,None,True))
        for n in range(36,56,4):
            self.assertEqual(p.observe(n,fault),'wait')
        self.assertEqual(p.observe(56,fault),'confirm')
        self.assertEqual(p.observe(58,fault,confirmed=True),'request')
        self.assertEqual((p.attempts,p.last_attempt,p.armed),(1,58,False))

    def test_supervise_rechecks_client_fault_and_time_limit(self):
        fault = sample(sessionCores=[])
        for fresh,delay,expected in [(sample(),0,1),(sample(sessionApps=[99]),0,0),(fault,7200,0)]:
            now = [0]
            records = iter([sample()]*3+[fault]*12+[{}])
            def read():
                now[0] += 4
                return next(records)
            checks = iter([fresh,fault])
            def confirm():
                now[0] += delay
                return next(checks)
            with patch.object(rec,'fast_samples',return_value=nullcontext(read)), \
                    patch.object(rec,'read_fast',side_effect=confirm), \
                    patch.object(rec.time,'monotonic',side_effect=lambda:now[0]), \
                    patch.object(rec,'verify_request',return_value=True) as reload, \
                    redirect_stdout(io.StringIO()):
                rec.supervise(81)
                self.assertEqual(reload.call_count,expected)
                if expected:
                    reload.assert_called_once_with(81,True)

    def test_partial_route_loss_warns_without_restarting_or_requiring_dual_stack(self):
        v4 = sample()
        v6 = sample(routes=[dict(id=1,route='v4'),dict(id=7,route='v6')])
        dual = sample(routes=v4['routes']+[dict(id=7,route='v6')])
        for remaining in (v4,v6):
            p = rec.RecoveryPolicy(81)
            for n in (0,4,8):
                p.observe(n,remaining)
            self.assertTrue(p.armed)
            self.assertEqual(p.state(remaining),'ready')
            p = rec.RecoveryPolicy(81)
            for n in (0,4,8):
                p.observe(n,dual)
            for n in range(12,80,4):
                self.assertEqual(p.observe(n,remaining),'wait')
                self.assertEqual(p.state(remaining),'partial')
            self.assertEqual(p.state(dual),'ready')
            self.assertEqual(p.attempts,0)

    def test_client_switch_stops_and_uncertainty_blocks(self):
        for data in (sample(sessionApps=[99]),sample(sessionApps=[]),sample(sessionApps=[81,82]),{}):
            self.assertEqual(prime().observe(12,data),'stop')
        for data in (sample(proxy='missing'),sample(routes=None),sample(routes=[]),
                     sample(apps=[{'name':'tailscaled'}])):
            p = prime()
            for n in range(12,80,4):
                self.assertEqual(p.observe(n,data),'wait')

    def test_rate_limit_and_attempt_cap(self):
        p=prime()
        fault=sample(sessionCores=[])
        actions=[]
        for n in range(12,720,4):
            data=sample() if 36 <= n <= 44 or 336 <= n <= 344 else fault
            action=p.observe(n,data)
            if action=='confirm':
                action=p.observe(n,data,confirmed=True)
            if action!='wait':
                actions.append((n,action))
            if action=='stop':
                break
        self.assertEqual(actions,[(32,'request'),(332,'request'),(632,'stop')])

    def test_invalid_pid_never_reaches_powershell(self):
        with patch.object(rec,'_powershell') as run:
            for bad in (False, 0, -1, '12',None,2**31):
                self.assertEqual(rec.request_reload(bad,True),'unavailable')
            run.assert_not_called()
            rec.request_reload(81,True)
            self.assertIn('$automatic=$true',run.call_args.args[0])

    @skipUnless(sys.platform=='win32','Windows mutex required')
    def test_windows_exclusive_recovery_and_release(self):
        import os
        with rec.recovery_lock(os.getpid()) as first:
            self.assertTrue(first)
            with rec.recovery_lock(os.getpid()) as second:
                self.assertFalse(second)
        with rec.recovery_lock(os.getpid()) as again:
            self.assertTrue(again)

    def test_unavailable_lock_blocks_manual_and_automatic(self):
        with patch.object(rec.sys,'platform','win32'), patch.object(rec,'read_fast',return_value=sample()), \
                patch.object(rec,'recovery_lock',return_value=nullcontext(False)), \
                patch.object(rec,'verify_request') as reload, patch.object(rec,'supervise') as monitor, \
                patch.object(rec,'guard_notice',return_value='notice'), \
                patch('builtins.input',side_effect=['1','2','q']),redirect_stdout(io.StringIO()):
            self.assertEqual(rec.main(),0)
            reload.assert_not_called()
            monitor.assert_not_called()

    def test_single_stack_probe_filters_other_family_and_rechecks(self):
        for name,route in [('ipv4','v4'),('ipv6','v6')]:
            data = sample(routes=[dict(id=1,route='v4'),dict(id=7,route=route)])
            with patch.object(rec,'read_fast',return_value=data),redirect_stdout(io.StringIO()), \
                    patch.object(rec.live_network,'_resolve',return_value={'ipv4':'ipv4','ipv6':'ipv6'}), \
                    patch.object(rec.live_network,'_connect',return_value='tls') as connect:
                rec.probe()
                connect.assert_called_once_with(name)
        with patch.object(rec,'read_fast',side_effect=[sample(),sample(sessionApps=[99])]), \
                redirect_stdout(io.StringIO()), patch.object(rec.live_network,'_resolve',return_value={'ipv4':'mock'}), \
                patch.object(rec.live_network,'_connect') as connect:
            rec.probe()
            connect.assert_not_called()

    def test_no_probe_after_local_failure(self):
        with redirect_stdout(io.StringIO()), patch.object(rec,'read_fast',return_value=sample(routes=[])), \
                patch.object(rec.live_network,'_resolve') as lookup:
            rec.probe()
            lookup.assert_not_called()

    def test_decline_or_exit_does_not_change_state(self):
        with patch.object(rec.sys,'platform','win32'),patch.object(rec,'_powershell') as cmd, \
                patch.object(rec,'read_fast',return_value=sample()),patch.object(rec,'supervise') as monitor, patch.object(rec,'recovery_lock',return_value=nullcontext(True)), \
                patch.object(rec,'guard_notice',return_value='notice'), \
                patch('builtins.input',side_effect=['3','n','2','n','4','q']),redirect_stdout(io.StringIO()):
            self.assertEqual(rec.main(),0)
            cmd.assert_not_called()
            monitor.assert_not_called()

    def test_no_false_web_success_or_blind_retry(self):
        with patch.object(rec,'request_reload',return_value='toggle') as cmd, \
                patch.object(rec,'read_fast') as query, patch.object(rec.time,'sleep') as sleep, \
                redirect_stdout(io.StringIO()) as out:
            self.assertFalse(rec.verify_request(81,True))
            cmd.assert_called_once()
            query.assert_not_called()
            sleep.assert_not_called()
            cmd.return_value='requested'
            query.return_value=sample()
            self.assertTrue(rec.verify_request(81,False))
            sleep.assert_called_once_with(15)
            self.assertIn('网页是否可用还需复测',out.getvalue())

    def test_a_refused_reload_says_that_nothing_was_sent(self):
        for result in ('hidden', 'owner', 'unsupported', 'unavailable'):
            with self.subTest(result), patch.object(rec,'request_reload',return_value=result), \
                    patch.object(rec.time,'sleep') as wait, patch('builtins.print') as out:
                self.assertFalse(rec.verify_request(81,False))
                text = ' '.join(str(call.args[0]) for call in out.call_args_list)
                wait.assert_not_called()
                self.assertEqual('没有发出' in text, result != 'unavailable')
                self.assertIn('重启服务', text)

    def test_guard_notice_tells_protection_from_a_broken_network(self):
        self.assertIn('不是它拦的', rec.guard_notice('guard 0 0'))
        self.assertIn('无法判断', rec.guard_notice('unavailable'))
        for result, shown, absent in (('guard 0 15','断网开关','局域网 DNS'), ('guard 4 0','局域网 DNS','断网开关')):
            text = rec.guard_notice(result)
            self.assertIn(shown, text)
            self.assertNotIn(absent, text)
            self.assertIn(rec.UNLOCK, text.splitlines()[-2])
            self.assertIn('真实 IP', text)
            self.assertEqual('不是断线保护' in text, result == 'guard 4 0')
        self.assertEqual(rec.guard_notice('guard 4 15').count(rec.UNLOCK), 1)
        # Reading never changes a rule, and the manual prints the same line.
        self.assertNotIn('Disable-', rec._GUARD)
        self.assertIn(rec.UNLOCK, Path(__file__).with_name('RECOVERY.md').read_text(encoding='utf8'))

    @skipUnless(sys.platform=='win32','Windows PowerShell required')
    def test_windows_guard_query_reads_the_real_firewall(self):
        self.assertRegex(rec._powershell(rec._GUARD), r'^guard [0-9]+ [0-9]+$')

    def test_controller_scope(self):
        for marker in ('GetOwnerSid','OperationTimeoutSec','SessionId','menuReload','togEnableTun','ToggleState]::On','HasExited'):
            self.assertIn(marker,rec._RELOAD)
        for marker in ('Stop-Process','SendKeys','Start-Process','Set-Dns','Set-Net','Disable-Net','Restart-Net'):
            self.assertNotIn(marker,rec._RELOAD+rec._FLUSH)
        self.assertEqual(rec._RELOAD.count('$invoke.Invoke()'),1)
        self.assertIn('v2rayn_recovery.py',Path(__file__).with_name('Start-Recovery.cmd').read_text(encoding='utf8'))

    @skipUnless(sys.platform=='win32' or shutil.which('pwsh'),'PowerShell parser needed')
    def test_parse_real_control_and_cache_commands_without_invoking(self):
        shell = 'powershell.exe' if sys.platform=='win32' else 'pwsh'
        for code in (rec._RELOAD,rec._FLUSH,rec._GUARD,rec.UNLOCK):
            parsed = subprocess.run([shell,'-NoProfile','-NonInteractive','-Command',
                                     '[void][scriptblock]::Create([Console]::In.ReadToEnd())'],
                                    input=code.encode('ascii'),capture_output=True,timeout=20)
            self.assertEqual(parsed.returncode,0,parsed.stderr[-400:])

    @skipUnless(sys.platform=='win32','Windows PowerShell required')
    def test_windows_controller_stops_at_wrong_process(self):
        # Windows process identifiers are multiples of four. No real target can match.
        self.assertEqual(rec.request_reload(2147483647,True),'changed')


class StabilityTests(TestCase):
    @staticmethod
    def processes(*names, unrelated=()):
        owners = [dict(id=82+i,name=name) for i,name in enumerate(names)]
        other = [dict(id=150+i,name=name) for i,name in enumerate(unrelated)]
        return sample(apps=[dict(name='v2rayn',id=81)]+owners+other,
                      sessionCores=[a['id'] for a in owners+other],
                      ownedCores=[a['id'] for a in owners])

    def baseline(self, data):
        policy = rec.RecoveryPolicy(81)
        for n in (0,4,8):
            self.assertEqual(policy.observe(n,data),'wait')
        self.assertTrue(policy.armed)
        return policy

    def test_partial_core_loss_with_unrelated_replacement(self):
        both = self.processes('sing-box','xray')
        for remaining in (self.processes('sing-box'),self.processes('sing-box',unrelated=('xray',))):
            policy = self.baseline(both)
            for n in range(12,613,4):
                self.assertEqual(policy.observe(n,remaining),'wait')
                self.assertEqual(policy.state(remaining),'corePartial')
            self.assertEqual(policy.state(both),'ready')
            self.assertEqual(policy.attempts,0)
        self.assertEqual(rec.classify(self.processes(unrelated=('mihomo',))),'multiple')
        self.assertEqual(rec.classify(dict(both,ownedCores=None)),'ownerUnknown')
        self.assertEqual(rec.classify(dict(both,ownedCores=[123456])),'ownerUnknown')
        self.assertEqual(rec.classify(self.processes()),'core')

    def test_multiple_instances_of_same_core_and_changed_pids(self):
        both = self.processes('xray','xray')
        policy = self.baseline(both)
        self.assertEqual(policy.state(self.processes('xray')),'corePartial')
        moved = self.processes('xray','xray')
        moved['apps'][1]['id']=moved['ownedCores'][0]=moved['sessionCores'][0]=94
        self.assertEqual(policy.state(moved),'ready')
        self.assertEqual(policy.state(self.processes('xray','sing-box')),'corePartial')

    def test_new_stack_or_core_must_be_stable_to_join_baseline(self):
        one = self.processes('sing-box')
        two = self.processes('sing-box','xray')
        dual = dict(one,routes=one['routes']+[dict(id=7,route='v6')])
        for expanded, expected in [(two,'corePartial'),(dual,'partial')]:
            policy = self.baseline(one)
            for n in (12,16):
                policy.observe(n,expanded)
                self.assertEqual(policy.state(one),'ready')
            policy.observe(20,expanded)
            self.assertEqual(policy.state(one),expected)
            self.assertEqual(policy.state(expanded),'ready')
            policy = self.baseline(one)
            for n,d in [(12,expanded),(16,one),(20,expanded),(24,expanded)]:
                policy.observe(n,d)
            self.assertEqual(policy.state(one),'ready')

    def test_no_restart_when_another_adapter_takes_a_route(self):
        for present in (True,False):
            for prefix in ('v4','hi4','g6'):
                p = prime()
                data = sample()
                data['routes']=[dict(id=1,route='v4'),dict(id=9,route=prefix)]
                if not present:
                    data['cards'].pop()
                data['cards'].append(dict(id=9,kind='other',state='Up'))
                for n in range(12,80,4):
                    self.assertEqual(p.observe(n,data),'wait')
                    self.assertEqual(p.state(data),'multiple')
                self.assertFalse(p.armed)

    def test_new_route_without_active_owner_pauses_even_if_target_also_vanishes(self):
        for keep_target in (True,False):
            for known in (True,False):
                p = prime()
                moved = sample()
                if not keep_target:
                    moved['cards'].pop()
                if known:
                    moved['cards'].append(dict(id=9,kind='other',state='Disconnected'))
                for route in moved['routes'][1:]:
                    route['id']=9
                for n in range(12,76,4):
                    self.assertEqual(p.observe(n,moved),'wait')
                    self.assertEqual(p.state(moved),'routeOwner')
                # Once the unrelated routes disappear, a stale route at the
                # original target index does not block genuine loss recovery.
                lost = sample(cards=sample()['cards'][:1])
                self.assertEqual([p.observe(n,lost) for n in range(76,97,4)],['wait']*5+['confirm'])
                self.assertEqual(p.observe(97,moved,confirmed=True),'wait')
                self.assertEqual(p.attempts,0)
                reused = sample(cards=lost['cards']+[dict(id=7,kind='other',state='Disconnected')])
                self.assertEqual(p.state(reused),'routeOwner')

    def test_virtual_host_uplink_is_not_a_free_pass_for_split_routes(self):
        data = sample()
        data['routes'][0]['id']=9
        data['cards'].append(dict(id=9,kind='other',state='Up'))
        self.assertEqual(rec.classify(data),'uplink')
        data['cards'][-1]['virtualUplink']=True
        p = self.baseline(data)
        lost = dict(data,cards=data['cards'][::2],routes=data['routes'][:1])
        self.assertEqual([p.observe(n,lost) for n in range(12,33,4)],['wait']*5+['confirm'])
        self.assertEqual(p.observe(33,lost,confirmed=True),'request')
        data['routes'].append(dict(id=9,route='hi4'))
        self.assertEqual(rec.classify(data),'multiple')

    def test_missing_inventory_pauses_and_never_bridges_fault_time(self):
        lost = sample(cards=sample()['cards'][:1],routes=sample()['routes'][:1])
        for gap in (sample(routes=None),sample(cards=None),sample(apps=None,sessionApps=None),
                    {'samplingGap':True},sample(ownedCores=None)):
            p = prime()
            for n in range(12,29,4):
                self.assertEqual(p.observe(n,lost),'wait')
            self.assertEqual(p.observe(32,gap),'wait')
            self.assertIsNone(p.bad_since)
            self.assertTrue(p.armed)
            for n in range(36,56,4):
                self.assertEqual(p.observe(n,lost),'wait')
            self.assertEqual(p.observe(56,lost),'confirm')
            self.assertEqual(p.observe(57,gap,confirmed=True),'wait')
            self.assertEqual(p.attempts,0)
            self.assertEqual(p.observe(58,sample(sessionApps=[99])),'stop')

    def test_worker_gap_then_same_client_still_recovers(self):
        now = [0]
        lost = sample(cards=sample()['cards'][:1],routes=sample()['routes'][:1])
        for gap in ({'samplingGap':True},sample(routes=None),sample(sessionApps=None)):
            records = iter([sample()]*3+[gap]+[lost]*6+[{}])
            def read():
                now[0] += 4
                return next(records)
            with patch.object(rec,'fast_samples',return_value=nullcontext(read)), \
                    patch.object(rec,'read_fast',return_value=lost), \
                    patch.object(rec.time,'monotonic',side_effect=lambda:now[0]), \
                    patch.object(rec,'verify_request',return_value=True) as reload, \
                    redirect_stdout(io.StringIO()):
                rec.supervise(81)
                reload.assert_called_once_with(81,True)

    def test_unreadable_immediately_after_request_does_not_imply_success(self):
        with patch.object(rec,'request_reload',return_value='requested') as send, \
                patch.object(rec.time,'sleep'),patch.object(rec,'read_fast',return_value={'samplingGap':True}), \
                redirect_stdout(io.StringIO()) as status:
            self.assertTrue(rec.verify_request(81,True))
            self.assertIn('尚未确认恢复',status.getvalue())
            send.assert_called_once()
