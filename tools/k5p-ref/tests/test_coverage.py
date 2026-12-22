"""Every vector id in spec §10's tables appears in a vector file: nothing is
skipped silently."""

import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(HERE, "..", "..", "spec", "k5p-v1.md")
VEC = os.path.join(HERE, "vectors")


def spec_ids():
    with open(SPEC) as f:
        text = f.read()
    sec = text[text.index("## 10. Test vectors"):text.index("## 11.")]
    return sorted(set(re.findall(r"^\| (V\d+|N\d+[a-z]?) \|", sec, re.M)))


def covered():
    ids = set()
    for name in os.listdir(VEC):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(VEC, name)) as f:
            blob = f.read()
        for m in re.findall(r'"id": "([^"]+)"', blob):
            for part in re.split(r",\s*", m):
                r = re.match(r"^([VN])(\d+)([a-z]?)-\1?(\d+)$", part)
                if r:
                    for n in range(int(r.group(2)), int(r.group(4)) + 1):
                        ids.add("%s%d" % (r.group(1), n))
                else:
                    ids.add(part.split()[0])
        for m in re.findall(r'"(N\d+[a-z]?)[ ,"]', blob):
            ids.add(m)
    return ids


# Rows of spec §10 recorded elsewhere, each with its reason: listed here by name, so nothing is skipped silently
ELSEWHERE = {
    "N102": "recorded in k5-net (behaviour test): the alarm in status",
}


class TestCoverage(unittest.TestCase):
    def test_every_spec_vector_is_generated(self):
        want = spec_ids()
        self.assertGreater(len(want), 60)
        missing = [i for i in want if i not in covered() and i not in ELSEWHERE]
        self.assertEqual(missing, [], "vectors in spec §10 with no generated vector")


if __name__ == "__main__":
    unittest.main()
