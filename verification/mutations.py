"""Run directional and queue mutations in a disposable copy of the source."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def replace(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError(f"review mutation anchor in {path.name}")
    path.write_text(text.replace(old, new))


def run(command, directory, env):
    return subprocess.run(command, cwd=directory, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)


def check():
    paths = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "-z"],
                                    cwd=ROOT).decode().split("\0")
    lean = os.environ.get("LEAN", "lean")
    with tempfile.TemporaryDirectory(prefix="masque-mutations-") as tmp:
        checkout = Path(tmp) / "src"
        for rel in filter(None, paths):
            source = ROOT / rel
            if source.is_file():
                dest = checkout / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, dest)
        env = {**os.environ, "CARGO_NET_OFFLINE": "true"}
        # Reuse compiled dependencies. The mutated library is built from a
        # distinct path, with separate Cargo fingerprints for local crates.
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "target"))
        cases = [
            ("tcp-response-fin", "src/server/shard_packets.rs", "if !finished {", "if true {",
             "shard_request_reset_preserves_unacknowledged_tcp_response_fin"),
            ("unread-ordinary", "src/connection.rs", "let association = match self.request_datagrams.get(&id) {",
             "if self.quic.stream_readable(id) { return datagram_input::Input::Drop; }\n        let association = match self.request_datagrams.get(&id) {",
             "ordinary_open_request_aborts_with_unread_h3_data"),
            ("purge", "src/server/capsules.rs", "id == stream_id / 4", "id != stream_id / 4",
             "close_purges_only_unserialized_ids_and_preserves_sibling_delivery"),
            ("receive", "src/connection/datagram_input.rs", "Self::Unknown | Self::Closed => Input::Drop",
             "Self::Unknown => Input::Drop, Self::Closed => Input::DecodeContext",
             "native_decisions_match_request_state_before_context"),
        ]
        for name, rel, old, new, test in cases:
            path = checkout / rel
            base = path.read_bytes()
            command = ["cargo", "test", "--lib", "--locked", test]
            positive = run(command, checkout, env)
            if positive.returncode or "1 passed" not in positive.stdout:
                raise RuntimeError(f"{name} positive control failed")
            replace(path, old, new)
            negative = run(command, checkout, env)
            if not negative.returncode or f"{test} ... FAILED" not in negative.stdout:
                raise RuntimeError(f"{name} failed to produce the expected assertion failure")
            path.write_bytes(base)
            print(f"{name}: production positive passed and mutant failed", flush=True)
        model = checkout / "verification/models/Lifecycle.lean"
        base = model.read_bytes()
        for name, old, new in [
            ("purge", "responseOpen := false, queued := 0", "responseOpen := false"),
            ("direction", "requestOpen := false }", "requestOpen := false, responseOpen := false }"),
        ]:
            replace(model, old, new)
            result = run([lean, "-DwarningAsError=true", str(model)], checkout, env)
            if not result.returncode or "error:" not in result.stdout:
                raise RuntimeError(f"{name} missing model counterexample")
            model.write_bytes(base)
            print(f"{name}: model mutation detected", flush=True)


if __name__ == "__main__":
    check()
