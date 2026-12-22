import unittest

from anyshare_sync_probe.cli import build_parser


class CliTestCase(unittest.TestCase):
    def test_run_accepts_explicit_new_name_retry_experiment(self) -> None:
        args = build_parser().parse_args(
            [
                "run",
                "--node-id",
                "mac-a",
                "--state-root",
                "/tmp/state",
                "--server-url",
                "https://anyshare.example",
                "--root-docid",
                "gns://run-root",
                "--signin-public-key",
                "/tmp/signin.pem",
                "--peer-node",
                "win-b",
                "--max-probes",
                "31",
                "--retry-pending-after",
                "60",
            ]
        )

        self.assertEqual(args.retry_pending_after, 60)


if __name__ == "__main__":
    unittest.main()
