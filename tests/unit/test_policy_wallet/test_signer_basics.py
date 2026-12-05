

def test_audit_log_is_hash_chained_and_tamper_evident(tmp_path, monkeypatch):
    """KI-016: audit() chains each line to the previous one; history.verify_audit_chain detects edits and deletions."""
    import json
    from policy_wallet import history, signer as signer_mod
    from types import SimpleNamespace
    log = tmp_path / "audit.jsonl"
    log.write_text(json.dumps({"event": "legacy"}) + "\n", encoding="utf-8")     # a pre-chain line is accepted
    monkeypatch.setattr(signer_mod, "Paths", SimpleNamespace(audit=log))
    for ev in ("a", "b", "c"):
        signer_mod.SessionSigner.audit(object(), ev, n=1)
    assert history.verify_audit_chain(log) == (True, 3)
    lines = log.read_text(encoding="utf-8").splitlines()
    log.write_text(chr(10).join([lines[0], lines[2], lines[3]]) + chr(10), encoding="utf-8")   # delete the first chained line
    assert history.verify_audit_chain(log)[0] is False
