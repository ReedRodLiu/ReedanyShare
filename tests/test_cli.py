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

    def test_run_rejects_retry_experiment_in_evidence_mode(self) -> None:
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
                "1",
                "--retry-pending-after",
                "60",
                "--evidence-mode",
                "--contract-manifest",
                "/tmp/manifest.json",
                "--approved-fingerprint",
                "abc",
                "--resolved-lock",
                "/tmp/lock.txt",
                "--repo-root",
                "/tmp/repo",
            ]
        )
        from anyshare_sync_probe.cli import handle_run

        with self.assertRaisesRegex(ValueError, "evidence mode does not permit --retry-pending-after"):
            handle_run(args)

    def test_run_rejects_non_positive_retry_pending_after(self) -> None:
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
                "1",
                "--retry-pending-after",
                "0",
            ]
        )
        from anyshare_sync_probe.cli import handle_run

        with self.assertRaisesRegex(ValueError, "--retry-pending-after must be positive"):
            handle_run(args)


if __name__ == "__main__":
    unittest.main()
