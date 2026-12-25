import unittest

import attack


class Tools(unittest.TestCase):
    def test_what_is_one(self):
        for name, description, kind in (
            ("someone/DllInjector", "", "cheat"), ("someone/tool", "An external hack for a game", "cheat"), ("someone/AimBot-2", "", "cheat"), ("someone/x", "免杀", "malware"), ("someone/TokenGrabber", "", "malware"),
            ("someone/shellcode_loader", "", "malware"), ("someone/x", "Proof of concept for CVE-2026-1234", "attack"), ("someone/UACBypass", "", "attack"), ("Someone.KMSAuto", "", "piracy"), ("someone/x", "Windows activator", "piracy"),
            ("someone/MyVirus", "for fun", "malware"),
        ):
            with self.subTest(name, description=description):
                self.assertEqual((attack.tool(name, description) or "").split(":")[0], kind)

    def test_what_is_none(self):
        for name, description in (
            ("Notepad++.Notepad++", "A free source code editor"), ("someone/RatDetector", "Finds a remote access trojan"), ("someone/AntiCheat", "Anti-cheat for servers"), ("someone/cheatsheet", "A cheat sheet for Git"),
            ("Vendor.AntiVirus", "Protects against ransomware"), ("someone/VirusTotalUploader", ""), ("VirusFan/editor", ""), ("Someone.Democrat", "A ratio of c2h5oh"), ("someone/x", ""),
        ):
            with self.subTest(name, description=description):
                self.assertIsNone(attack.tool(name, description))


if __name__ == "__main__":
    unittest.main()
