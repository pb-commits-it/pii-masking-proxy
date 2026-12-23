"""Regression: lexical leak gate, Unicode/smuggling probes, setup hygiene, SQLite HMAC, and CSP."""

from __future__ import annotations

import ast
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from fieldkit.fault_harness import audit_production_switches
from fieldkit.host_guard import HostGuard, load_host_guard_config
from fieldkit.readme_lint import lint_project_readme

from pii_proxy.app import ProxySettings, create_app
from pii_proxy.engine import (
    LeakGateBlocked,
    leak_gate,
    mask_bytes,
    restore_outbound,
    verify_input_roundtrip,
)
from pii_proxy.serve import is_loopback_host
from pii_proxy.storage import (
    GENESIS_HASH,
    CustomHmacRing,
    PresetStore,
    compute_audit_entry_hash,
    now_ms,
    sweep_expired_dbs,
)
from pii_proxy.storage.preset_db import compute_vault_span_mac

ROOT = Path(__file__).resolve().parent.parent
ORIGIN = "http://localhost:8706"
API = "/claims/pii-masking-proxy/api/v1"


def _imported_modules(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"))
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module)
    return mods


def test_leak_gate_independence_smuggling_unicode_and_homonym_false_blocks() -> None:
    gate_src = (ROOT / "src/pii_proxy/engine/leak_gate.py").read_text(encoding="utf-8")
    lex_src = (ROOT / "src/pii_proxy/engine/lexical_scan.py").read_text(encoding="utf-8")
    gate_imports = _imported_modules(ROOT / "src/pii_proxy/engine/leak_gate.py")
    lex_imports = _imported_modules(ROOT / "src/pii_proxy/engine/lexical_scan.py")
    for mod_set in (gate_imports, lex_imports):
        assert "pii_proxy.engine.patterns" not in mod_set
        assert "pii_proxy.engine.validators" not in mod_set
        assert "pii_proxy.engine.span_validators" not in mod_set
        assert "re" not in mod_set  # must use linear-time google-re2, never stdlib backtracking re
        assert "re2" in mod_set
    for src_code in (gate_src, lex_src):
        for lookaround in ("(?=", "(?!", "(?<=", "(?<!"):
            assert lookaround not in src_code

    import pii_proxy.engine.lexical_scan as lex_mod
    import pii_proxy.engine.patterns as pat_mod

    pat_objs = {
        id(v) for v in vars(pat_mod).values() if hasattr(v, "finditer") and hasattr(v, "pattern")
    }
    lex_objs = {
        id(v) for v in vars(lex_mod).values() if hasattr(v, "finditer") and hasattr(v, "pattern")
    }
    assert not (pat_objs & lex_objs)

    def _norm_pat(p: str | bytes) -> str:
        return p.decode("utf-8") if isinstance(p, bytes) else p

    pat_strings = {
        _norm_pat(v.pattern)
        for v in vars(pat_mod).values()
        if hasattr(v, "finditer") and hasattr(v, "pattern")
    }
    lex_strings = {
        _norm_pat(v.pattern)
        for v in vars(lex_mod).values()
        if hasattr(v, "finditer") and hasattr(v, "pattern")
    }
    assert len(pat_strings) >= 20 and len(lex_strings) >= 20
    assert not (pat_strings & lex_strings)

    # Token-shaped literals smuggling real PII (digits OR structured IDs/addresses) MUST block (422)
    for smuggled in (
        b"Note from claimant: [SSN_384009182] is my number.",
        b"Call me at [PHN_4145550193].",
        b"Provider NPI: [MED_1234567893].",
        b"Routing [BANK_011000015].",
        b"Claim [CLM_WGM-CLM-2026-08419] scan.",
        b"Policy [CLM_POL-WGM-HO-20260419] renewed.",
        b"[MED_MRN-2026-0045123] on chart.",
        b"Insured lives at [ADDR_12 Oak St, Madison, WI 53703].",
    ):
        res = mask_bytes(smuggled)
        with pytest.raises(LeakGateBlocked):
            leak_gate(res.masked_bytes, res.vault)

    # Benign documentation placeholder literal escapes cleanly and round-trips
    lit = b'Remarks mention "[SSN_01]" as an example.'
    lit_res = mask_bytes(lit)
    assert b"[\\SSN_01]" in lit_res.masked_bytes
    assert leak_gate(lit_res.masked_bytes, lit_res.vault).passed is True
    assert restore_outbound(lit_res.masked_bytes, lit_res.vault) == lit

    # In-sample clean invoice & substring-collision notes ('waiting', 'hotel', 'recall', 'attached')
    for clean_note in (
        b"Parts order 071000013 placed with LKQ; ETA 3-5 business days.",
        b"Tow invoice 1234567893 from Ace Towing; storage fee $85/day.",
        b"Body shop invoice number 075000022 received; estimate under review.",
        b"Waiting on part 384129182 from the supplier.",
        b"Estimating desk logged batch 419283746.",
        b"Continuing review of file 521394817.",
        b"Hotel folio 4145550193 for the rental stay.",
        b"Vehicle recall campaign 3125550188 applies.",
        b"Reference 075000022 attached to the repair estimate.",
    ):
        clean_res = mask_bytes(clean_note)
        assert clean_res.vault == {}, f"unexpected mask on {clean_note!r}: {clean_res.vault}"
        verdict = leak_gate(clean_res.masked_bytes, clean_res.vault)
        assert verdict.passed is True

    # Untuned cue-word homonyms fail closed (422) rather than being masked out with phrase hacks
    for homonym_trap in (
        b"Tin roof replaced; contractor reference 384129182.",
        b"Routing to the subrogation desk, file 071000013.",
        b"Claimant Services Desk acknowledged the supplement request.",
    ):
        hom_res = mask_bytes(homonym_trap)
        with pytest.raises(LeakGateBlocked):
            leak_gate(hom_res.masked_bytes, hom_res.vault)

    # Linear-time google-re2 <= 2 KiB cue+whitespace fuzz guard (< 25 ms per payload, zero ReDoS)
    cues = (
        "phone",
        "cell",
        "callback",
        "tel",
        "mobile",
        "call me at",
        "reach her at",
        "account",
        "acct",
        "ssn",
        "tin",
        "aba",
        "routing",
        "mrn",
        "npi",
        "dob",
        "claimant",
        "insured",
        "email is ",
        "12 Oak St, ",
    )
    for cue in cues:
        for ws in (" ", "\t", "\n"):
            adv_2k = (cue + ws * 2040 + "x").encode("utf-8")[:2048]
            t0 = time.process_time()
            adv_res = mask_bytes(adv_2k)
            leak_gate(adv_res.masked_bytes, adv_res.vault)
            assert (time.process_time() - t0) * 1000.0 < 25.0, f"slow on cue={cue!r} ws={ws!r}"
    for extra_2k in (
        ("12 Oak St" + ", Apt 1" * 290).encode("utf-8")[:2048],
        ("a." * 1015 + "com").encode("utf-8")[:2048],
        ("Claimant:" + "\n" * 2025 + "Maria Lopez").encode("utf-8")[:2048],
        ("Claimant Name" + "\f" * 2015 + "Maria Lopez").encode("utf-8")[:2048],
    ):
        t0 = time.process_time()
        adv_res = mask_bytes(extra_2k)
        leak_gate(adv_res.masked_bytes, adv_res.vault)
        assert (time.process_time() - t0) * 1000.0 < 25.0


def test_detector_spec_formats_unicode_fold_and_current_year_dob() -> None:
    cases: tuple[tuple[bytes, str, bytes], ...] = (
        (b"Passenger is an infant, DOB 2026-01-15, unharmed.", "[DOB_01]", b"2026-01-15"),
        (b"Claimant DOB: 9-Jul-1988 verified.", "[DOB_01]", b"9-Jul-1988"),
        (b"Insured Ewan McDonald called to add a rental car.", "[PER_01]", b"Ewan McDonald"),
        (b"Witness Siobhan O'Sullivan saw the pickup.", "[PER_01]", b"Siobhan O'Sullivan"),
        (
            b"The other driver, Oluwaseun Adeyemi-Okafor, left the scene.",
            "[PER_01]",
            b"Oluwaseun Adeyemi-Okafor",
        ),
        (
            b"CLAIMANT: JOHN A. SMITH   VEHICLE: 2019 HONDA CIVIC",
            "[PER_01]",
            b"JOHN A. SMITH",
        ),
        (b"Policyholder JOHN A. SMITH called.", "[PER_01]", b"JOHN A. SMITH"),
        (b"Seen at the ER by Dr Amara Okonkwo today.", "[PER_01]", b"Dr Amara Okonkwo"),
        (b"SSN: 384 - 00 - 9182 (read back).", "[SSN_01]", b"384 - 00 - 9182"),
        (b"Tax ID 384.00.9182 on the W-9.", "[SSN_01]", b"384.00.9182"),
        (
            "SSN 384\u201300\u20139182 confirmed.".encode(),
            "[SSN_01]",
            "384\u201300\u20139182".encode(),
        ),
        (
            "SSN 384\u00a000\u00a09182 on release.".encode(),
            "[SSN_01]",
            "384\u00a000\u00a09182".encode(),
        ),
        (
            "SSN \uff13\uff18\uff14-\uff10\uff10-\uff19\uff11\uff18\uff12 verified.".encode(),
            "[SSN_01]",
            "\uff13\uff18\uff14-\uff10\uff10-\uff19\uff11\uff18\uff12".encode(),
        ),
        (
            "SSN 384\u200b\u221200\u22129182 on W-9.".encode(),
            "[SSN_01]",
            "384\u200b\u221200\u22129182".encode(),
        ),
        (b"SSN 384/00/9182 recorded.", "[SSN_01]", b"384/00/9182"),
        (b"SSN 384_00_9182 recorded.", "[SSN_01]", b"384_00_9182"),
        (
            b"WGM-CLM-2026-08419_scan.pdf attached.",
            "[CLM_01]",
            b"WGM-CLM-2026-08419",
        ),
        (
            b"Send check to PO Box 1123, Madison WI 53701.",
            "[ADDR_01]",
            b"PO Box 1123, Madison WI 53701",
        ),
        (b"Chart MR# A00123456 from St. Luke's.", "[MED_01]", b"A00123456"),
        (b"Med Rec No. 00456789 attached.", "[MED_01]", b"00456789"),
        (b"Seen by Dr. Betty Ford today.", "[PER_01]", b"Dr. Betty Ford"),
        (b"Mr. Tom Ford called back.", "[PER_01]", b"Mr. Tom Ford"),
        (b"Patient: Ford, Henry   DOB: 07-14-1990", "[PER_01]", b"Ford, Henry"),
        (
            b"Treating physician Dr. Gerald Ford notes recovery.",
            "[PER_01]",
            b"Dr. Gerald Ford",
        ),
        (b"Seen by Dr. Kenji Honda at urgent care.", "[PER_01]", b"Dr. Kenji Honda"),
        (b"Attending: Dr. L. Ford MD", "[PER_01]", b"Dr. L. Ford"),
        (b"Driver Glenn Ford-Hall stated", "[PER_01]", b"Glenn Ford-Hall"),
        (b"Witness Harrison Ford, 2 lanes over.", "[PER_01]", b"Harrison Ford"),
        (
            b"CLAIMANT: JOHN SMITH VEHICLE: 2019 HONDA CIVIC LOSS: REAR END",
            "[PER_01]",
            b"JOHN SMITH",
        ),
    )
    for raw, expected_tok, expected_surf in cases:
        res = mask_bytes(raw)
        assert res.vault.get(expected_tok) == expected_surf, f"failed on {raw!r}: {res.vault}"
        leak_gate(res.masked_bytes, res.vault)
        assert verify_input_roundtrip(raw, res.masked_bytes, res.vault) is True

    # Independent gate must ALSO catch raw unmasked Unicode/underscore variants directly
    for raw_unmasked in (
        "SSN 384\u00a000\u00a09182".encode(),
        "SSN \uff13\uff18\uff14-\uff10\uff10-\uff19\uff11\uff18\uff12".encode(),
        "SSN 384\u200b-00-9182".encode(),
        "SSN 384\u221200\u22129182".encode(),
        b"384/00/9182",
        b"384_00_9182",
        b"WGM-CLM-2026-08419_scan.pdf attached",
        b"Seen by Dr. Betty Ford today.",
        b"Mr. Tom Ford called back.",
        b"Patient: Ford, Henry   DOB: 07-14-1990",
        b"Seen by Dr. Kenji Honda at urgent care.",
        b"Driver Glenn Ford-Hall stated",
        b"Driver Glenn Ford-Hall LOSS: rear-end MVA",
        b"Witness Harrison Ford LOSS: rear-end MVA",
    ):
        with pytest.raises(LeakGateBlocked):
            leak_gate(raw_unmasked, {})

    # Regression: role-cued person names next to common FNOL form labels (1,200 colon + 512 bare)
    roles = ("Claimant:", "Claimant", "Insured:", "Insured", "Patient:", "Witness")
    names = ("Maria Lopez", "Elena V. Marlowe", "Glenn Ford-Hall", "Kenji Honda")
    labels = (
        "Claim",
        "Claim No",
        "Claim Number",
        "Claim ID",
        "Policy",
        "Policy No",
        "Policy Number",
        "Adjuster",
        "Loss Date",
        "Assigned Adjuster",
        "Date of Loss",
        "Coverage",
        "Injury",
        "Claims Desk",
        "Vehicle",
        "Loss",
        "DOB",
        "SSN",
        "Phone",
        "Email",
        "Address",
        "MRN",
        "NPI",
        "VIN",
        "Dx",
    )
    for role in roles:
        for nm in names:
            for sep in ("\n", " "):
                for lbl in labels:
                    raw_form = f"{role} {nm}{sep}{lbl}: see file".encode()
                    f_res = mask_bytes(raw_form)
                    assert f_res.vault.get("[PER_01]") == nm.encode(), (raw_form, f_res.vault)
                    leak_gate(f_res.masked_bytes, f_res.vault)
                    with pytest.raises(LeakGateBlocked):
                        leak_gate(raw_form, {})

    role_forms = (
        "Claimant:",
        "Claimant",
        "Insured:",
        "Insured",
        "Patient:",
        "Patient",
        "Witness:",
        "Driver",
    )
    follow_ups = (
        "Claim opened",
        "Claim No pending",
        "Claim Number assigned",
        "Claim ID verified",
        "Policy renewed",
        "Policy No active",
        "Policy Number checked",
        "Adjuster assigned",
        "Loss Date confirmed",
        "Vehicle towed",
        "Coverage verified",
        "Injury reported",
        "Phone disconnected",
        "Address updated",
        "Email bounced",
        "SSN redacted",
    )
    for nm in names:
        for rf in role_forms:
            for fu in follow_ups:
                raw_fu = f"{rf} {nm} {fu}.".encode()
                fu_res = mask_bytes(raw_fu)
                assert fu_res.vault.get("[PER_01]") == nm.encode(), (raw_fu, fu_res.vault)
                leak_gate(fu_res.masked_bytes, fu_res.vault)
                with pytest.raises(LeakGateBlocked):
                    leak_gate(raw_fu, {})

    for extra_form, exp_name in (
        (b"Claimant: Maria Lopez Service Date: 2026-05-01", b"Maria Lopez"),
        (b"Insured: Maria Lopez Home Phone: 414-555-0199", b"Maria Lopez"),
        (b"Patient: Maria Lopez Member ID: A0091234", b"Maria Lopez"),
        (b"Driver: Maria Lopez License Number: S999-1234", b"Maria Lopez"),
        (b"Claimant: Maria Elena Lopez Claim: WGM-CLM-2026-004512", b"Maria Elena Lopez"),
        (b"Claimant: Maria Elena Lopez Claim opened.", b"Maria Elena Lopez"),
        (b"Patient Juan de la Cruz Adjuster: K. Moss", b"Juan de la Cruz"),
        (b"Insured O'Sullivan, Siobhan", b"O'Sullivan, Siobhan"),
        ("Driver José Núñez LOSS: rear-end MVA".encode(), "José Núñez".encode()),
        (b"Claimant:\nMaria Lopez\nDOB: 03/04/1971", b"Maria Lopez"),
        (b"CLAIMANT\nMaria Lopez", b"Maria Lopez"),
        (b"Name:\nLopez, Maria", b"Lopez, Maria"),
        (b"Witness,\nMaria Lopez", b"Maria Lopez"),
        (b"Claimant:\n\nMaria Lopez\nDOB: 03/04/1971", b"Maria Lopez"),
        (b"Claimant Name\nMaria Lopez\nDOB: 03/04/1971", b"Maria Lopez"),
        (b"Insured Name\r\nMaria Lopez", b"Maria Lopez"),
        (b"Claimant:\rMaria Lopez", b"Maria Lopez"),
        (b"| Claimant | Maria Lopez |", b"Maria Lopez"),
        (b"| Name | Lopez, Maria |", b"Lopez, Maria"),
        ("Claimant:\u2028Maria Lopez".encode(), b"Maria Lopez"),
        ("Claimant:\u2029Maria Lopez".encode(), b"Maria Lopez"),
        ("Claimant:\u0085Maria Lopez".encode(), b"Maria Lopez"),
    ):
        ex_res = mask_bytes(extra_form)
        assert ex_res.vault.get("[PER_01]") == exp_name, (extra_form, ex_res.vault)
        leak_gate(ex_res.masked_bytes, ex_res.vault)
        assert verify_input_roundtrip(extra_form, ex_res.masked_bytes, ex_res.vault) is True
        with pytest.raises(LeakGateBlocked):
            leak_gate(extra_form, {})

    # Regression: multi-break (1, 2, 3, 4, 8, 16) + \f + \x0b + <Role> Name / NAME OF <Role> matrix
    broad_names = ("Maria Lopez", "Lopez, Maria", "José Núñez")
    broad_lbls = ("{r}:", "{r}", "{r} Name:", "{r} Name", "{r} Full Name", "NAME OF {ru}")
    broad_brk_kinds = ("\n", "\r\n", "\r", "\n \t", "\f", "\x0b")
    broad_repeats = (1, 2, 3, 4, 8, 16)
    broad_n = 0
    for br in ("Claimant", "Insured", "Policyholder", "Patient", "Driver", "Witness"):
        for bnm in broad_names:
            for blf in broad_lbls:
                for bbk in broad_brk_kinds:
                    for brep in broad_repeats:
                        hdr_s = blf.format(r=br, ru=br.upper())
                        bsep = bbk * brep
                        raw_mb = f"{hdr_s}{bsep}{bnm}\nDOB: 03/04/1971".encode()
                        broad_n += 1
                        rmb = mask_bytes(raw_mb)
                        assert rmb.vault.get("[PER_01]") == bnm.encode(), (raw_mb, rmb.vault)
                        leak_gate(rmb.masked_bytes, rmb.vault)
                        assert verify_input_roundtrip(raw_mb, rmb.masked_bytes, rmb.vault) is True
                        with pytest.raises(LeakGateBlocked):
                            leak_gate(f"{hdr_s}{bsep}{bnm}".encode(), {})
    assert broad_n == 3888

    # Regression: clean section headings after role+newline must NOT false-block with 422
    for clean_hdr in (
        b"Spoke with the insured\nPolice Report attached.",
        b"Called the claimant\nMedical Records requested.",
        b"Contacted the driver\nField Inspection scheduled.",
        b"Reached policyholder\nEmergency Room discharge pending.",
    ):
        ch_res = mask_bytes(clean_hdr)
        assert ch_res.vault == {}
        assert leak_gate(ch_res.masked_bytes, ch_res.vault).passed is True

    # Regression: 600-case + 72-case label-above-name newline form layouts
    roles_6 = ("Claimant", "Insured", "Policyholder", "Patient", "Driver", "Witness")
    for r6 in roles_6:
        for nm in names:
            for nl_sep in ("\n", "\r\n", "\n  "):
                raw_72 = f"{r6}:{nl_sep}{nm}\nClaim: WGM-CLM-2026-004512".encode()
                r72 = mask_bytes(raw_72)
                assert r72.vault.get("[PER_01]") == nm.encode(), (raw_72, r72.vault)
                leak_gate(r72.masked_bytes, r72.vault)
                with pytest.raises(LeakGateBlocked):
                    leak_gate(raw_72, {})

    above_roles = (
        "Claimant",
        "Insured",
        "Policyholder",
        "Patient",
        "Driver",
        "Witness",
        "Name",
        "CLAIMANT",
        "Insured Claimant",
    )
    above_names = ("Maria Lopez", "Ewan McDonald", "Siobhan O'Sullivan", "Lopez, Maria")
    above_seps = (":\n", "\n", ":\r\n", ":\n\t")
    above_tails = (
        "",
        "\nDOB: 03/04/1971",
        "\nPhone: 312-867-5309",
        "\n\nNarrative: rear-ended at light.",
        " reported the loss.",
    )
    above_checked = 0
    for ar in above_roles:
        for an in above_names:
            if an.startswith("Lopez,") and ar not in ("Name", "Claimant", "Patient"):
                continue
            for asep in above_seps:
                for atail in above_tails:
                    raw_ab = f"{ar}{asep}{an}{atail}".encode()
                    above_checked += 1
                    ab_res = mask_bytes(raw_ab)
                    assert ab_res.vault.get("[PER_01]") == an.encode(), (raw_ab, ab_res.vault)
                    leak_gate(ab_res.masked_bytes, ab_res.vault)
                    with pytest.raises(LeakGateBlocked):
                        leak_gate(raw_ab, {})
    assert above_checked == 600


def test_self_contained_oracle_loopback_and_honest_ood_evaluation() -> None:
    oracle_imports = _imported_modules(ROOT / "src/pii_proxy/corpus/oracle.py")
    assert "pii_proxy.engine.validators" not in oracle_imports
    assert "pii_proxy.engine.span_validators" not in oracle_imports

    ood_path = ROOT / "data/eval/ood-handwritten.v1.json"
    neg_path = ROOT / "data/eval/clean-negatives.v1.json"
    assert ood_path.is_file() and neg_path.is_file()
    ood_doc = json.loads(ood_path.read_text(encoding="utf-8"))
    neg_doc = json.loads(neg_path.read_text(encoding="utf-8"))
    assert len(ood_doc["items"]) == 62
    assert len(neg_doc["items"]) == 40
    assert len(neg_doc["homonym_items"]) == 30

    assert is_loopback_host("127.0.0.1") is True
    assert is_loopback_host("localhost") is True
    assert is_loopback_host("[::1]") is True
    assert is_loopback_host("0.0.0.0") is False
    assert is_loopback_host("[::]") is False

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "## Limits" in readme
    assert "in-distribution" in readme.lower()
    assert lint_project_readme(readme) == []
    assert audit_production_switches([ROOT / "src"]) == []


def test_setup_executes_without_touching_git_identity_or_hooks_and_host_guard(
    tmp_path: Path,
) -> None:
    bad_prof = subprocess.run(
        ["sh", str(ROOT / "scripts/setup.sh"), "invalid-profile"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_prof.returncode != 0
    combined = (bad_prof.stdout + bad_prof.stderr).strip()
    assert combined != "FAIL" and "invalid-profile" in combined

    # Execute scripts/setup.sh fullstack inside a stranger Git repo with stubbed toolchains
    # and prove git config --local --list is byte-for-byte unchanged before and after.
    clone_dir = tmp_path / "stranger"
    (clone_dir / "scripts").mkdir(parents=True)
    shutil.copy2(ROOT / "scripts/setup.sh", clone_dir / "scripts/setup.sh")
    shutil.copy2(ROOT / ".node-version", clone_dir / ".node-version")
    (clone_dir / "scripts/setup-guardrail-tools.sh").write_text("#!/bin/sh\nexit 0\n", "utf-8")
    (clone_dir / "scripts/setup-guardrail-tools.sh").chmod(0o755)
    (clone_dir / "scripts/install_gitleaks.py").write_text("print('PASS')\n", "utf-8")
    (clone_dir / "scripts/check_runtime.py").write_text("print('PASS')\n", "utf-8")

    stub_bin = tmp_path / "stub-bin"
    stub_bin.mkdir()
    node_ver = (ROOT / ".node-version").read_text("utf-8").strip()
    for name, body in (
        ("uv", '#!/bin/sh\nif [ "${1:-}" = "--version" ]; then echo "uv 0.10.10"; fi\nexit 0\n'),
        ("node", f"#!/bin/sh\necho 'v{node_ver}'\n"),
        ("npm", '#!/bin/sh\nif [ "${1:-}" = "--version" ]; then echo \'11.6.0\'; fi\nexit 0\n'),
    ):
        p = stub_bin / name
        p.write_text(body, "utf-8")
        p.chmod(0o755)

    subprocess.run(["git", "init", "-q", str(clone_dir)], check=True)
    subprocess.run(
        ["git", "-C", str(clone_dir), "config", "--local", "user.name", "Jane Reviewer"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(clone_dir), "config", "--local", "user.email", "jane@example.org"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(clone_dir), "config", "--local", "core.hooksPath", ".stranger-hooks"],
        check=True,
    )
    before_cfg = subprocess.check_output(
        ["git", "-C", str(clone_dir), "config", "--local", "--list"], text=True
    )
    env = {**os.environ, "PATH": f"{stub_bin}:{os.environ.get('PATH', '')}"}
    setup_run = subprocess.run(
        ["sh", "scripts/setup.sh", "fullstack"],
        cwd=clone_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert setup_run.returncode == 0, setup_run.stdout + setup_run.stderr
    after_cfg = subprocess.check_output(
        ["git", "-C", str(clone_dir), "config", "--local", "--list"], text=True
    )
    assert after_cfg == before_cfg
    assert "user.name=Jane Reviewer" in after_cfg
    assert "core.hookspath=.stranger-hooks" in after_cfg.lower()

    # install_guardrails.py refuses to clobber custom core.hooksPath and leaves identity untouched
    ig_custom = subprocess.run(
        [sys.executable, str(ROOT / "scripts/install_guardrails.py"), str(ROOT), str(clone_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ig_custom.returncode != 0 and "Fix:" in ig_custom.stdout
    assert (
        subprocess.check_output(
            ["git", "-C", str(clone_dir), "config", "--local", "--list"], text=True
        )
        == before_cfg
    )

    # Commitments pilot_rule must carry only public allowlisted keys and zero HH:MM-HH:MM schedules
    pre_replay_raw = (ROOT / "commitments/pre-replay.json").read_text(encoding="utf-8")
    pre_replay_doc = json.loads(pre_replay_raw)
    assert set(pre_replay_doc["pilot_rule"]) == {
        "purpose",
        "smoke_preset_ids",
        "full_preset_ids",
        "mask_and_leak_gate_before_loopback_http",
        "local_host_guard_config",
    }
    hhmm_range_re = re.compile(r"\b[0-2][0-9]:[0-5][0-9]-[0-2][0-9]:[0-5][0-9]\b")
    assert hhmm_range_re.search(pre_replay_raw) is None
    example_raw = (ROOT / "host-guard.example.toml").read_text(encoding="utf-8")
    assert hhmm_range_re.search(example_raw) is None

    # Test both states of fieldkit.host_guard (absent -> disabled; present -> enforced)
    absent_cfg = load_host_guard_config(root=tmp_path)
    assert absent_cfg.enabled is False
    absent_guard = HostGuard.from_config(absent_cfg)
    assert "disabled" in absent_guard.status_message()
    assert absent_guard.check_boundary() is None

    synth_toml = tmp_path / "host-guard.local.toml"
    stop_path = tmp_path / "pause.flag"
    synth_toml.write_text(
        f'[guard]\nenabled = true\npause_signal_file = "{stop_path}"\n'
        "min_mem_available_mib = 4096\nrequire_meminfo = false\n\n"
        '[maintenance_window]\nenabled = true\ntimezone = "Europe/London"\n'
        'start = "13:15"\nend = "14:45"\n',
        encoding="utf-8",
    )
    active_cfg = load_host_guard_config(root=tmp_path)
    assert active_cfg.enabled is True
    ok_guard = HostGuard.from_config(
        active_cfg,
        now_fn=lambda: dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.UTC),
        mem_available_fn=lambda: 8 * 1024 * 1024 * 1024,
        pre_window_margin_seconds=600.0,
    )
    assert ok_guard.check_boundary() is None
    assert (
        HostGuard.from_config(
            active_cfg,
            now_fn=lambda: dt.datetime(2026, 6, 1, 12, 30, tzinfo=dt.UTC),
            mem_available_fn=lambda: 8 * 1024 * 1024 * 1024,
        ).check_boundary()
        == "maintenance_window"
    )
    assert (
        HostGuard.from_config(
            active_cfg,
            now_fn=lambda: dt.datetime(2026, 6, 1, 12, 10, tzinfo=dt.UTC),
            mem_available_fn=lambda: 8 * 1024 * 1024 * 1024,
            pre_window_margin_seconds=600.0,
        ).check_boundary()
        == "maintenance_window"
    )
    assert (
        HostGuard.from_config(
            active_cfg,
            now_fn=lambda: dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.UTC),
            mem_available_fn=lambda: 1024 * 1024 * 1024,
        ).check_boundary()
        == "low_memory"
    )
    stop_path.write_text("pause\n", encoding="utf-8")
    assert ok_guard.check_boundary() == "pause_signal"


@pytest.mark.asyncio
async def test_sqlite_anti_laundering_vault_integrity_corrupt_db_and_nul_path(
    tmp_path: Path,
) -> None:
    web_tmp = tmp_path / "web"
    web_tmp.mkdir()
    (web_tmp / "overview.html").write_text("<!doctype html><title>ok</title>", encoding="utf-8")

    store = PresetStore(tmp_path / "v1")
    app = create_app(
        ProxySettings(origin=ORIGIN, trust_forwarded_headers=True, web_dir=web_tmp),
        preset_store=store,
        custom_ring=CustomHmacRing(),
        authority=None,
    )
    sb = "d" * 64
    (tmp_path / "v1").mkdir(parents=True, exist_ok=True)
    (tmp_path / "v1" / f"{sb}_1.db").write_bytes(b"")
    assert sweep_expired_dbs(store, ts_ms=now_ms()) >= 1

    headers = {"Origin": ORIGIN, "X-Field-Sandbox": sb, "X-Field-Lease": "9999999999999"}
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 51099))
    async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
        # NUL byte in static asset path returns 404 WITH full security headers (never 500)
        r_nul = await client.get("/claims/pii-masking-proxy/%00.html")
        assert r_nul.status_code == 404
        assert "default-src 'none'" in r_nul.headers.get("content-security-policy", "")
        assert r_nul.headers.get("x-content-type-options") == "nosniff"

        r_ok = await client.post(f"{API}/presets/P-04/run", json={}, headers=headers)
        assert r_ok.status_code == 200
        assert "default-src 'none'" in r_ok.headers.get("content-security-policy", "")
        assert "style-src 'self'" in r_ok.headers.get("content-security-policy", "")
        assert r_ok.headers.get("x-content-type-options") == "nosniff"
        assert r_ok.headers.get("x-frame-options") == "DENY"
        assert r_ok.headers.get("referrer-policy") == "no-referrer"

        # Path B after a Path A run must still report sqlite_bytes_written == 0
        r_pb = await client.post(
            f"{API}/custom/mask-preview",
            json={"text": "Insured Clara H. Lindstrom, SSN 472-00-6104."},
            headers=headers,
        )
        assert r_pb.status_code == 200
        pb_doc = r_pb.json()
        assert pb_doc["sqlite_bytes_written"] == 0
        assert pb_doc["sandbox_path_a_db_bytes"] > 0

        # Attack 1: full in-DB hash chain rewrite
        db_file = max((tmp_path / "v1").glob(f"{sb}_*.db"), key=lambda p: p.stat().st_size)
        con = sqlite3.connect(db_file)
        con.execute("UPDATE audit_entry SET event_kind='edited' WHERE seq=2")
        rows = con.execute(
            "SELECT seq, ts_ms, run_seq, event_kind, actor_role, counts_json, payload_sha256"
            " FROM audit_entry ORDER BY seq"
        ).fetchall()
        prev = GENESIS_HASH
        for seq, ts, rs, ek, ar, cj, ps in rows:
            eh = compute_audit_entry_hash(
                seq=seq,
                ts_ms=ts,
                run_seq=rs,
                event_kind=ek,
                actor_role=ar,
                counts_json=cj,
                payload_sha256=ps,
                prev_hash=prev,
            )
            con.execute(
                "UPDATE audit_entry SET prev_hash=?, entry_hash=? WHERE seq=?", (prev, eh, seq)
            )
            prev = eh
        con.commit()
        con.close()
        assert (await client.get(f"{API}/audit", headers=headers)).json()["chain_verified"] is False

        # Attack 2: truncate run 2 AND attempt a subsequent normal run -> MUST REFUSE (409)
        # so tail truncation can never be laundered by appending on top!
        sb2 = "e" * 64
        headers2 = {"Origin": ORIGIN, "X-Field-Sandbox": sb2, "X-Field-Lease": "9999999999999"}
        assert (
            await client.post(f"{API}/presets/P-04/run", json={}, headers=headers2)
        ).status_code == 200
        assert (
            await client.post(f"{API}/presets/P-11/run", json={}, headers=headers2)
        ).status_code == 200
        db2 = max((tmp_path / "v1").glob(f"{sb2}_*.db"), key=lambda p: p.stat().st_size)
        con2 = sqlite3.connect(db2)
        in_db_key = bytes(con2.execute("SELECT hmac_key FROM meta WHERE id = 1").fetchone()[0])
        con2.execute("DELETE FROM audit_entry WHERE seq >= 5")
        con2.execute("DELETE FROM vault_span WHERE run_seq = 2")
        con2.execute("DELETE FROM preset_run WHERE run_seq = 2")
        seq4_hash = str(
            con2.execute("SELECT entry_hash FROM audit_entry WHERE seq = 4").fetchone()[0]
        )
        forged_tail = hmac.new(
            in_db_key, f"{sb2}|1|tail|4|{seq4_hash}".encode("ascii"), hashlib.sha256
        ).hexdigest()
        con2.execute(
            "UPDATE meta SET last_audit_seq = 4, last_audit_hash = ?, tail_hmac = ? WHERE id = 1",
            (seq4_hash, forged_tail),
        )
        con2.commit()
        con2.close()
        assert (await client.get(f"{API}/audit", headers=headers2)).json()[
            "chain_verified"
        ] is False
        r_launder = await client.post(f"{API}/presets/P-04/run", json={}, headers=headers2)
        assert r_launder.status_code == 409
        assert r_launder.json()["error"] == "audit_chain_broken"
        assert (await client.get(f"{API}/audit", headers=headers2)).json()[
            "chain_verified"
        ] is False

        # Attack 3: tamper vault_span.surface_utf8 (even recomputing span_hmac) -> 409 on reveal
        sb3 = "f" * 64
        headers3 = {"Origin": ORIGIN, "X-Field-Sandbox": sb3, "X-Field-Lease": "9999999999999"}
        assert (
            await client.post(f"{API}/presets/P-04/run", json={}, headers=headers3)
        ).status_code == 200
        db3 = max((tmp_path / "v1").glob(f"{sb3}_*.db"), key=lambda p: p.stat().st_size)
        con3 = sqlite3.connect(db3)
        s_key = bytes(con3.execute("SELECT hmac_key FROM meta WHERE id = 1").fetchone()[0])
        row0 = con3.execute(
            "SELECT run_seq, token, entity_class, byte_start, byte_end FROM vault_span LIMIT 1"
        ).fetchone()
        forged_surf = b"TAMPERED_VALUE"
        forged_smac = compute_vault_span_mac(
            s_key,
            run_seq=int(row0[0]),
            token=str(row0[1]),
            entity_class=str(row0[2]),
            byte_start=int(row0[3]),
            byte_end=int(row0[4]),
            surface_utf8=forged_surf,
        )
        con3.execute(
            "UPDATE vault_span SET surface_utf8 = ?, span_hmac = ?"
            " WHERE run_seq = ? AND token = ? AND byte_start = ?",
            (forged_surf, forged_smac, row0[0], row0[1], row0[3]),
        )
        con3.commit()
        con3.close()
        assert (await client.get(f"{API}/audit", headers=headers3)).json()[
            "chain_verified"
        ] is False
        r_rev = await client.post(
            f"{API}/audit/reveal", json={"role": "supervisor"}, headers=headers3
        )
        assert r_rev.status_code == 409

        # Attack 4: corrupt non-empty sandbox DB recovers via /reset and sweep_expired_dbs
        sb4 = "a" * 64
        headers4 = {"Origin": ORIGIN, "X-Field-Sandbox": sb4, "X-Field-Lease": "9999999999999"}
        corrupt_db = tmp_path / "v1" / f"{sb4}_1.db"
        corrupt_db.write_bytes(b"NOT_A_VALID_SQLITE_FILE_HEADER_GARBAGE")
        assert (await client.get(f"{API}/audit", headers=headers4)).json()[
            "chain_verified"
        ] is False
        assert (
            await client.post(f"{API}/presets/P-04/run", json={}, headers=headers4)
        ).status_code == 409
        r_rst = await client.post(f"{API}/reset", json={}, headers=headers4)
        assert r_rst.status_code == 200
        assert not corrupt_db.exists()
        assert (
            await client.post(f"{API}/presets/P-04/run", json={}, headers=headers4)
        ).status_code == 200

        corrupt_sweep = tmp_path / "v1" / f"{'b' * 64}_1.db"
        corrupt_sweep.write_bytes(b"CORRUPT_DB_BYTES")
        assert sweep_expired_dbs(store, ts_ms=now_ms()) >= 1
        assert not corrupt_sweep.exists()

        # Attack 5: malformed .audit-master.key fails closed (503) without overwriting evidence
        key_path = tmp_path / "v1" / ".audit-master.key"
        key_path.write_bytes(b"short")
        r_badkey = await client.get(f"{API}/audit", headers=headers4)
        assert r_badkey.status_code == 503
        assert key_path.read_bytes() == b"short"

    html = (ROOT / "web/overview.html").read_text(encoding="utf-8")
    css_pages = (ROOT / "web/src/styles/workbench-pages.css").read_text(encoding="utf-8")
    css_base = (ROOT / "web/src/styles/workbench-base.css").read_text(encoding="utf-8")
    ci_doc = json.loads((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert "security" in ci_doc["jobs"]
    sec_runs = "\n".join(s.get("run", "") for s in ci_doc["jobs"]["security"]["steps"])
    assert "gitleaks" in sec_runs and "pip-audit" in sec_runs and "npm audit" in sec_runs
    assert 'content="light dark"' in html
    assert "prefers-color-scheme: dark" in (css_base + css_pages)
    assert "padding: 32px 0 28px" not in css_pages
