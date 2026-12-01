"""Reachability and one-guard relaxations of the symbolic rules."""
from pathlib import Path
from tempfile import TemporaryDirectory

# Each extra rule preserves the baseline executions and relaxes one guard.
CASES = {
    "binding": ("admission_reachable", """
        [ !Issued(source,listener,cid), Slot(listener,cid), Fr(~other) ]
        --[ Admit(~other,listener,cid) ]-> [ Occupied(listener,cid) ]"""),
    "unique_live_slot": ("admission_reachable", """
        [ !Issued(source,listener,cid), Occupied(listener,cid) ]
        --[ Admit(source,listener,cid) ]-> [ Occupied(listener,cid) ]"""),
    "observed_before_release": ("release_reachable", """
        [ PendingObservation(conn,gen,fresh) ] --[ Released(conn,fresh) ]-> []"""),
    "tls_epoch": ("tls_reachable", """
        [ Epoch(ctx,cert,key), !Ticket(original,old), Fr(~conn) ]
        --[ Resumed(original,ctx) ]->
        [ Epoch(ctx,cert,key), Session(~conn,'complete') ]"""),
    "no_early_dispatch": ("tls_reachable", """
        [ Session(conn,phase) ] --[ Dispatch(conn,phase) ]-> []"""),
    "active_retry": ("ech_reachable", """
        [ Epoch(ctx,cert,key), Previous(ctx,old) ] --[ RetryConfig(ctx,old) ]->
        [ Epoch(ctx,cert,key), Previous(ctx,old) ]"""),
}


def check(model, run, require):
    source = model.read_text()
    output = run("tamarin-prover", "--quit-on-warning", "--prove", str(model))
    require(output, r"^\s*repeat_reachable \(exists-trace\): verified ")
    with TemporaryDirectory() as scratch:
        for lemma, (witness, rule) in CASES.items():
            for name, kind in [(witness, "exists"), (lemma, "all")]:
                require(output, rf"^\s*{name} \({kind}-trace[s]?\): verified ")
            variant = Path(scratch) / f"{lemma}.spthy"
            variant.write_text(source.replace("\nlemma tls_reachable",
                                              "\nrule Relaxed:\n" + rule + "\n\nlemma tls_reachable"))
            result = run("tamarin-prover", "--quit-on-warning", "--stop-on-trace=BFS", "--bound=20", f"--prove={witness}",
                         f"--prove={lemma}", str(variant))
            require(result, rf"^\s*{witness} \(exists-trace\): verified ")
            require(result, rf"^\s*{lemma} \(all-traces\): falsified ")
            print(f"  {witness} reachable, {lemma} verified, relaxation falsified", flush=True)
