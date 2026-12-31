"""Release export boundaries; these tests never activate live kernel controls."""
from pathlib import Path
import tempfile
import unittest
import m37

class ReleaseTests(unittest.TestCase):
    def source(self, root):
        for name in ('Cargo.toml','Cargo.lock','LICENSE','NOTICE','.gitignore'):
            (root/name).write_text('test source\n')
        (root/'README.md').write_text('private history\n<!-- PUBLIC_RELEASE_START -->\n# Public guide\n<!-- PUBLIC_RELEASE_END -->\n')
        for folder in ('src','tests','benchmarks','workloads','evidence'):
            (root/folder).mkdir()
        (root/'src/main.rs').write_text('fn main() {}\n')
        (root/'evidence/private.json').write_text('private data')
        (root/'AGENTS.md').write_text('private instructions')
        (root/'research').mkdir()
        (root/'research/private.c').write_text('research code')

    def test_export_is_allowlisted_and_manifest_detects_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';root.mkdir();self.source(root)
            out=Path(d)/'snapshot'
            m37.snapshot(root,out,{'observations':[],'sources':[]})
            m37.verify_snapshot(out)
            self.assertFalse((out/'AGENTS.md').exists())
            self.assertFalse((out/'research').exists())
            self.assertFalse((out/'evidence/private.json').exists())
            self.assertNotIn('private history',(out/'README.md').read_text())
            (out/'src/main.rs').write_text('tampered')
            with self.assertRaises(ValueError):m37.verify_snapshot(out)
            with self.assertRaises(FileExistsError):m37.snapshot(root,out,{})

    def test_symlink_sources_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'source';root.mkdir();self.source(root)
            (root/'src/link.rs').symlink_to(root/'AGENTS.md')
            with self.assertRaises(ValueError):m37.snapshot(root,Path(d)/'snapshot',{})

if __name__=='__main__':unittest.main()
