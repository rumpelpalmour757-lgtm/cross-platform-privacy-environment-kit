"""Drive the real view's buttons and request payload. No filesystem or client bridge."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which('node'), 'Node.js')
class PageChoices(unittest.TestCase):
    def test_explicit_login_choices_both_systems(self):
        harness = """
const fs = require('node:fs'), vm = require('node:vm');
const ctx = vm.createContext({window:{addEventListener(){}},document:{addEventListener(){}},
                             setInterval(){}, clearInterval(){}});
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
vm.runInContext(`(async () => {
  const results = [];
  for (const system of ['windows', 'mac']) {
    let prepared;
    me = {system};
    const data = {bytes:100,count:2};
    const list = {done:true,program:true,reset_available:true,caches:[{id:'debug'}],switches:[],
      standard:{data,desktop:data,caches:[{id:'cli-cache',bytes:3,count:1,title:'Test'}]},
      tips:['<example>'],along:true,app:system==='windows'?'msix':'mac'};
    window.pywebview={api:{clean_look:async()=>list,clean_prepare:async input=>{prepared=input;return {done:false};}}};
    show = () => {};
    work = (_, fn) => fn();
    document.querySelector = () => ({scrollTop:0});
    await acts.clean();
    const before = cleaning();
    await acts.cleanrun();
    const initial = prepared;
    const pick = (id, value=true) => acts.cleanpick('one '+Number(value)+' '+id);
    pick('clear_account_cache');
    const logoutLinked = clean.out;
    pick('out',false);
    const cacheOff = !clean.clear_account_cache;
    pick('clear_account_cache');
    pick('reset_id');
    pick('full_desktop');
    pick('data');
    const fullOff = !clean.full_desktop && clean.data;
    pick('full_desktop');
    pick('app');
    await acts.cleanrun();
    results.push({initial,logoutLinked,cacheOff,fullOff,prepared,before});
  }
  return results;
})()`,ctx).then(v => console.log(JSON.stringify(v)));
"""
        js = Path(__file__).parent / 'ui' / 'app.js'
        results = json.loads(subprocess.check_output(['node', '-e', harness, str(js)], timeout=15))
        self.assertEqual(len(results), 2)
        for case in results:
            self.assertIn('Cowork', case['before'])
            self.assertIn('重新登录', case['before'])
            self.assertIn('&#60;example&#62;', case['before'])
            self.assertNotIn('debug', case['before'])
            self.assertTrue(case['fullOff'] and case['logoutLinked'] and case['cacheOff'])
            default = {'standard': True, 'caches': ['cli-cache'], 'switches': {}, 'data': False, 'app': False,
                       'reset_id': False, 'clear_account_cache': False, 'sign_out': False, 'full_desktop': False}
            self.assertEqual(case['initial'], default)
            self.assertEqual(case['prepared'], dict(default, app=True, reset_id=True, clear_account_cache=True,
                                                     sign_out=True, full_desktop=True))
