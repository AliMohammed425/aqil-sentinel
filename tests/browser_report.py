"""Exercise the local-only review panel with in-memory synthetic results."""

import hashlib
import json

from playwright.sync_api import expect

NS = "http://checklists.nist.gov/xccdf/1.2"


def xml(rows, version="1", profile="demo", target="example.invalid"):
    return f"""<TestResult xmlns="{NS}" id="example" version="{version}">
    <benchmark href="demo.xml" id="benchmark-demo"/>
    <profile idref="{profile}"/><target>{target}</target>
    {rows}</TestResult>"""


def rule(name, status):
    return f'<rule-result idref="{name}"><result>{status}</result></rule-result>'


def review(page):
    panel = page.locator(".local-review")
    panel.locator("summary").click()
    observed = []

    def monitor(request):
        if request.url.startswith(("http:", "https:")):
            observed.append((request.method, request.url, request.post_data_buffer))

    page.on("request", monitor)

    def choose(which, content):
        panel.get_by_label(which + " XML").set_input_files(
            {
                "name": "fixture.xml",
                "mimeType": "application/xml",
                "buffer": content.encode(),
            }
        )

    rows = (
        rule("example-one", "pass")
        + rule("example-two", "notchecked")
        + rule("example-three", "fail")
    )
    baseline = xml(rows)
    arf="http://scap.nist.gov/schema/asset-reporting-format/1.1"
    def bundle(content):
        return f'<asset-report-collection xmlns="{arf}"><reports><report id="test-report"><content>{content}</content></report></reports></asset-report-collection>'
    choose("Baseline",bundle(baseline+baseline))
    expect(panel.get_by_text("Expected one XCCDF",exact=False)).to_be_visible()
    choose("Baseline",bundle(baseline))
    expect(panel.get_by_text("ARF 1.1 · test-report")).to_be_visible()
    with page.expect_download() as summary:
        panel.get_by_text("Download assessment summary").click()
    contents=summary.value.path().read_text()
    assert hashlib.sha256(bundle(baseline).encode()).hexdigest() in contents
    assert "notchecked" in contents
    print("PASS ARF single-result handling and text export")
    choose("Baseline", baseline)
    expect(panel.get_by_text("3 recorded · 2 require review")).to_be_visible()
    expect(panel.locator("tbody tr")).to_have_count(3)
    for key in ("version", "profile", "target"):
        choose("Follow-up", xml(rows, **{key: "different"}))
        expect(panel.get_by_role("alert")).to_contain_text(key)
        expect(panel.get_by_text("Download local review")).to_have_count(0)
    choose("Follow-up", baseline.replace(' id="benchmark-demo"', ""))
    expect(panel.get_by_role("alert")).to_contain_text("benchmark")
    choose("Follow-up", "<broken>")
    expect(panel.get_by_text("Expected XCCDF", exact=False)).to_be_visible()
    expect(panel.get_by_text("Download local review")).to_have_count(0)
    later = xml(
        rule("example-one", "pass")
        + rule("example-three", "pass")
        + rule("new", "error")
    )
    choose(
        "Follow-up",
        f'<Benchmark xmlns="{NS}" id="benchmark-demo"><version>1</version>{later}</Benchmark>',
    )
    expect(panel.get_by_text("3 matching rows")).to_be_visible()
    expect(panel.locator("tbody tr", has_text="example-two")).to_contain_text("missing")
    panel.get_by_label("Filter rules").fill("three")
    expect(panel.locator("tbody tr")).to_have_count(1)
    with page.expect_download() as event:
        panel.get_by_text("Download local review").click()
    result = json.loads(event.value.path().read_text())
    assert result["first"]["sha256"] == hashlib.sha256(baseline.encode()).hexdigest()
    assert not result["verified"] and len(result["comparison"]["rows"]) == 3
    with page.expect_download() as template:
        panel.get_by_text("Download blank checklist").click()
    data = json.loads(template.value.path().read_bytes())
    assert data["baselineSha256"] == result["first"]["sha256"]
    assert data["followUpSha256"] == result["last"]["sha256"]
    evidence = b"local-only-fixture-evidence"
    data["rules"] = [
        {
            "id": "example-one",
            "kind": "manual",
            "baseline": hashlib.sha256(evidence).hexdigest(),
            "followUp": "0" * 64,
        },
        {"id": "absent", "kind": "automated"},
    ]

    def checklist(contents):
        panel.get_by_label("Checklist JSON").set_input_files(
            {
                "name": "demo.json",
                "mimeType": "application/json",
                "buffer": json.dumps(contents).encode(),
            }
        )

    download = panel.get_by_text("Download local review")
    for change, message in [
        ({"version": "wrong"}, "version"),
        ({"baselineSha256": "0" * 64}, "digests"),
        ({"rules": data["rules"] * 2}, "duplicate"),
        ({"rules": [{"id": "m", "kind": "manual", "baseline": "bad"}]}, "SHA-256"),
    ]:
        checklist(data | change)
        expect(panel.get_by_role("alert")).to_contain_text(message)
        expect(download).to_be_disabled()
    checklist(data)
    expect(panel.get_by_text("Baseline · 1 missing · 2 require review")).to_be_visible()
    expect(panel.get_by_text("file missing", exact=True)).to_have_count(2)

    def attach(content):
        panel.get_by_label("Evidence files").set_input_files(
            {"name": "private-name.txt", "mimeType": "text/plain", "buffer": content}
        )

    attach(evidence)
    expect(panel.get_by_text("digest matched", exact=True)).to_have_count(1)
    with page.expect_download() as reviewed:
        download.click()
    raw = reviewed.value.path().read_bytes()
    assert evidence not in raw and b"private-name.txt" not in raw
    summary = json.loads(raw)["coverage"]
    assert summary["baseline"]["rules"][0]["review"] is True
    assert summary["baseline"]["rules"][0]["evidence"] == "digest matched"
    assert summary["followUp"]["rules"][0]["evidence"] == "file missing"
    assert summary["followUp"]["rules"][1]["status"] == "missing"
    attach(evidence + b"changed")
    expect(panel.get_by_text("file missing", exact=True)).to_have_count(2)
    panel.get_by_text("Clear checklist").click()
    expect(panel.get_by_label("Evidence files")).to_have_count(0)
    expect(download).to_be_enabled()
    checklist(data)
    expect(panel.get_by_label("Evidence files")).to_be_visible()
    choose("Follow-up", later)
    expect(panel.get_by_label("Evidence files")).to_have_count(0)
    expect(panel.get_by_text("3 matching rows")).to_be_visible()
    print("PASS local expected-rule coverage, digest binding and evidence isolation")
    panel.get_by_text("Clear local files").click()
    expect(panel.locator("tbody")).to_have_count(0)
    choose(
        "Baseline",
        xml(
            rule("duplicate", "fail")
            + rule("duplicate", "pass")
            + rule("unknown", "unexpected")
            + '<rule-result idref="override"><result>pass</result><override/></rule-result>'
        ),
    )
    expect(panel.get_by_text("4 recorded · 4 require review")).to_be_visible()
    expect(panel.get_by_text("multiple instances", exact=True)).to_have_count(2)
    expect(panel.get_by_text("overridden", exact=True)).to_be_visible()
    choose("Baseline", xml("".join(rule(f"r{i}", "pass") for i in range(26))))
    expect(panel.locator("tbody tr")).to_have_count(25)
    panel.get_by_text("Next rules").click()
    expect(panel.locator("tbody tr")).to_have_count(1)
    for content, message in (
        ("<!DOCTYPE demo>" + baseline, "Document types"),
        ("<broken>", "Expected XCCDF"),
        (xml(""), "10,000"),
        (baseline.replace(NS, "urn:other"), "Expected XCCDF"),
    ):
        choose("Baseline", content)
        expect(panel.get_by_text(message, exact=False)).to_be_visible()
        expect(panel.locator("tbody")).to_have_count(0)
    panel.get_by_text("Clear local files").click()
    panel.locator("summary").click()
    page.remove_listener("request", monitor)
    assert all(
        method == "GET"
        and body is None
        and "example.invalid" not in url
        and "example-one" not in url
        for method, url, body in observed
    )
    print(
        "PASS local XCCDF review, mismatch rejection, comparison, filtering, download and no uploads"
    )
