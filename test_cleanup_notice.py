"""Check the real result page before anyone follows its backup advice."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which('node'), 'Node.js')
class CleanupNoticeTests(unittest.TestCase):
    def test_keep_private_backup_until_every_step_succeeds(self):
        script = """
const vm = require('node:vm'), fs = require('node:fs');
const box = {window: {addEventListener() {}}, document: {addEventListener() {}}};
vm.createContext(box);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), box);
console.log(JSON.stringify(vm.runInContext(`[true, false].map(ok => {
  clean = {lines: [['备份', '已完成', true], ['清理', '结果', ok]], batch: 'claude-full-20270102-010203-a1a1a1a1'};
  return cleaned();
})`, box)));
"""
        source = Path(__file__).with_name('ui') / 'app.js'
        full, partial = json.loads(subprocess.check_output(['node', '-e', script, str(source)], timeout=15))
        for page in (full, partial):
            self.assertIn('里面可能有登录信息和聊天记录，请勿分享。', page)
            self.assertIn('移走的文件先放在备份文件夹里，所以现在还没有省出空间。', page)
        self.assertIn('用几天没问题，再自己把那个文件夹删掉。', full)
        self.assertIn('只删这次的备份子文件夹', full)
        self.assertIn('claude-full-20270102-010203-a1a1a1a1', full)
        self.assertNotIn('删掉', partial)
        self.assertIn('请保留这次的完整备份', partial)
