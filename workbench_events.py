"""On-demand Windows event timeline. No message, XML, adapter name or query text."""
import json
from datetime import datetime, timedelta

from machine_runtime import ps
from tun_observe import TAIPEI


CHANNELS = {'System': '系统', 'Microsoft-Windows-WLAN-AutoConfig/Operational': '无线网络',
            'Application': '应用程序'}
KINDS = {
    'dns': 'DNS 查询超时', 'reset': '网络适配器重置事件', 'tcp': 'TCP 端口分配异常',
    'sleep': '进入睡眠或待机', 'wake': '退出睡眠或待机', 'memory': '系统资源不足',
    'join': '无线网络连接成功', 'fail': '无线网络连接失败', 'drop': '无线网络断开',
    'crash': '代理程序错误', 'hang': '代理程序无响应',
}
# Look only at the application name field for application failure events.
# Return small, bounded summaries even when the log contains a burst of failures.
_QUERY = r"""
$start = (Get-Date).AddHours(-48)
foreach ($name in 'System','Microsoft-Windows-WLAN-AutoConfig/Operational','Application') {
    $ids = switch ($name) {
        'System' { 1014,10400,10401,10402,4227,4231,42,107,506,507,1,2004 }
        'Application' { 1000,1002 }
        default { 8001,8002,8003 }
    }
    $state = 'ok'
    $items = @()
    try {
        if (!(Get-WinEvent -ListLog $name).IsEnabled) { throw 'Unavailable' }
        $events = @(Get-WinEvent -FilterHashtable @{LogName=$name;Id=$ids;StartTime=$start} -MaxEvents 600)
        if ($events.Count -ge 600) { $state = 'limit' }
        $items = @(foreach ($e in $events) {
            $key = switch -Regex ("$($e.ProviderName)/$($e.Id)") {
                '^Microsoft-Windows-DNS-Client/1014$' { 'dns' }
                '^(Microsoft-Windows-)?NDIS/1040[012]$' { 'reset' }
                '^(Microsoft-Windows-)?Tcpip/(4227|4231)$' { 'tcp' }
                '^Microsoft-Windows-Kernel-Power/(42|506)$' { 'sleep' }
                '^Microsoft-Windows-(Kernel-Power/(107|507)|Power-Troubleshooter/1)$' { 'wake' }
                '^Microsoft-Windows-Resource-Exhaustion-Detector/2004$' { 'memory' }
                '^Microsoft-Windows-WLAN-AutoConfig/8001$' { 'join' }
                '^Microsoft-Windows-WLAN-AutoConfig/8002$' { 'fail' }
                '^Microsoft-Windows-WLAN-AutoConfig/8003$' { 'drop' }
                '^(Application Error/1000|Application Hang/1002)$' {
                    if ($e.Properties.Count -gt 0 -and
                        [string]$e.Properties[0].Value -match '^(v2rayN|xray|sing[-_]?box|mihomo|v2ray)\.exe$') {
                        if ($e.Id -eq 1002) { 'hang' } else { 'crash' }
                    }
                }
            }
            if ($key) {
                @{kind=$key;at=([DateTimeOffset]$e.TimeCreated).ToUnixTimeSeconds()}
            }
        })
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $state = 'unavailable' }
    }
    [pscustomobject]@{channel=$name;status=$state;events=$items} | ConvertTo-Json -Depth 4 -Compress
}
"""


def timeline(rows, focus=None):
    events, notes = [], []
    for key, name in CHANNELS.items():
        row = rows.get(key, {})
        status = row.get('status')
        if status not in ('ok', 'limit'):
            notes.append(name + '日志未读到，可能未启用或缺少权限。')
            continue
        if status == 'limit':
            notes.append(name + '日志已达到读取上限，仅核对最近 600 条候选事件。')
        for item in row['events']:
            if item.get('kind') in KINDS and type(item.get('at')) is int:
                when = datetime.fromtimestamp(item['at'], TAIPEI)
                if focus is None or abs(when - focus) <= timedelta(minutes=5):
                    events.append((when, name, KINDS[item['kind']]))
    events.sort(key=lambda item: item[0])
    title = '最近 48 小时' if focus is None else f'{focus:%m-%d %H:%M:%S} 前后 5 分钟（限近 48 小时）'
    lines = [title + '   /   台北时间', '同一时段出现的事件只能提示关联。适配器事件未区分物理网卡和隧道。',
             *notes, '']
    if not events:
        lines.append('已读取的范围内未见匹配事件。缺失日志、空闲和未记录的异常均无法排除。')
    else:
        lines.extend(f'{t:%m-%d %H:%M:%S}   {source}   ·   {kind}' for t, source, kind in events)
    return '\n'.join(lines)


def collect():
    data = [json.loads(line) for line in ps(_QUERY).decode('utf-8-sig').splitlines() if line]
    return {row['channel']: row for row in data}


def read(focus=None):
    return timeline(collect(), focus)
