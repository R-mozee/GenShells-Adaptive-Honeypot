from src.deception import DeceptionEngine, SessionState
from src.deception import known_commands as k
from src.deception.engine import strip_prompt_lines
from src.logging_util import SessionLogger, hash_secret


def test_typos_are_unknown():
    assert k.classify("ngnix -v") == (False, "ngnix")
    assert k.classify("sl")[0] is False


def test_real_and_ambiguous_commands_are_known():
    for c in ["nginx -v", "ls;pwd", "sudo ls", "sudo -u bob ls", "LANG=C ls",
              "./x.sh", "cd /tmp; wget http://x", "", "  "]:
        assert k.classify(c)[0] is True, c


def test_not_found_wording():
    assert k.not_found("ngnix") == "bash: ngnix: command not found"
    assert k.not_found("ngnix", exec_mode=True) == "bash: line 1: ngnix: command not found"


def test_prompt_lines_are_stripped():
    text = "ok\n[root@srv-prod-01 ~]#\nroot@srv-prod-01:~#\ndone"
    assert strip_prompt_lines(text) == "ok\ndone"


def test_unknown_command_never_reaches_llm():
    class Boom:
        def generate(self, *a, **kw):
            raise AssertionError("LLM must not be called for an unknown command")

    eng = DeceptionEngine("B", Boom())
    st = SessionState(hostname="srv-prod-01", emulated_os="Ubuntu 24.04 LTS", username="root")
    r = eng.respond("ngnix -v", st)
    assert r["text"] == "bash: ngnix: command not found"
    assert r["source"] == "deterministic"
    r = eng.respond("ngnix -v", st, exec_mode=True)
    assert r["text"] == "bash: line 1: ngnix: command not found"


def test_password_is_never_stored_in_plaintext(tmp_path):
    lg = SessionLogger(str(tmp_path / "s.jsonl"), "testsalt")
    rec = lg.new_session("1.2.3.4", 1, "B", "shell", "SSH-2.0-x", "u", "hunter2", "password")
    assert "hunter2" not in rec.to_json()
    assert rec.password_len == 7
    assert rec.password_tried == hash_secret("hunter2", "testsalt")
    assert len(rec.password_tried) == 16


def test_publickey_keeps_its_fingerprint(tmp_path):
    lg = SessionLogger(str(tmp_path / "s.jsonl"), "testsalt")
    rec = lg.new_session("1.2.3.4", 1, "B", "shell", "SSH-2.0-x", "u", "AAAAkeyprefix", "publickey")
    assert rec.password_tried == "AAAAkeyprefix"
    assert rec.password_len == 0
