import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import kiri_plugin_sdk as kiri


class TestKiriPluginSDK(unittest.TestCase):
    def test_run_check_and_host_call(self) -> None:
        inp = io.StringIO(
            "\n".join([
                json.dumps({"job": "j1", "kind": "hello"}),
                json.dumps({"job": "j2", "kind": "check", "ref": "nginx:latest"}),
                json.dumps({"call": "c1", "result": 7}),
            ]) + "\n"
        )
        out = io.StringIO()

        def handle(job, host):
            if job["kind"] == "check" and job.get("ref", "").endswith(":latest"):
                prev = host.store_get("blocked")
                self.assertEqual(prev, 7)
                return kiri.block("pin a tag")
            return kiri.allow()

        kiri.run(handle, inp=inp, out=out)
        frames = [json.loads(line) for line in out.getvalue().strip().splitlines()]
        self.assertEqual(len(frames), 3)
        self.assertEqual(frames[2]["result"]["answer"], "block")

    def test_containers_act_uses_do_field(self) -> None:
        inp = io.StringIO(json.dumps({"call": "c1", "result": {}}) + "\n")
        out = io.StringIO()
        host = kiri.Host(inp=inp, out=out)
        host.containers_act("c1", "restart")
        frame = json.loads(out.getvalue().strip())
        self.assertEqual(frame["op"], "containers.act")
        self.assertEqual(frame["args"], {"id": "c1", "do": "restart"})


if __name__ == "__main__":
    unittest.main()
