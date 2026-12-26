import base64
import json
import socket
import sys
import threading
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import domain_checker as dc  # noqa: E402

D = "shop.example"
GOOD_DMARC = "v=DMARC1; p=reject; rua=mailto:it@shop.example"


def key(bits, form=serialization.PublicFormat.SubjectPublicKeyInfo):
    public = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    return base64.b64encode(public.public_bytes(serialization.Encoding.DER, form)).decode()


KEY_2048 = key(2048)


class FakeDns:
    def __init__(self, records):
        self.records = {(D, "NS"): ["ns1.shop.example."], (D, "MX"): ["10 mx.shop.example."], **records}

    def ask(self, name, kind):
        return self.records.get((name, kind), [])


def look(spf="v=spf1 ip4:192.0.2.1 -all", dmarc=GOOD_DMARC, more=None, domain=D, selectors=()):
    records = {(D, "TXT"): [spf] if spf else [], (f"_dmarc.{D}", "TXT"): [dmarc] if dmarc else [],
               (f"google._domainkey.{D}", "TXT"): [f"v=DKIM1; k=rsa; p={KEY_2048}"]}
    return dc.check(FakeDns({**records, **(more or {})}), domain, selectors)


def titles(result):
    return [f.title for f in result.findings]


# --- the answer

def test_well_protected_domain():
    result = look()
    assert titles(result) == [] and dc.answer(result).startswith("HARD")
    assert result.records["DKIM"] == ["google: rsa key"]


@pytest.mark.parametrize("dmarc, start", [
    (None, "YES"), ("v=DMARC1; p=none; rua=mailto:a@b.example", "YES"), ("v=DMARC1; rua=mailto:a@b.example", "YES"),
    ("v=DMARC1; p=quarantine", "PARTLY"), ("v=DMARC1; p=reject; t=y", "PARTLY"), ("v=DMARC1; p=REJECT", "HARD")])
def test_dmarc_decides_the_answer(dmarc, start):
    assert dc.answer(look(dmarc=dmarc)).startswith(start)


def test_spf_that_allows_everyone_beats_a_strict_dmarc():
    result = look(spf="v=spf1 +all")
    assert "SPF allows the whole internet to send" in titles(result)
    assert dc.answer(result).startswith("YES")


def test_spf_alone_is_not_enough():
    assert dc.answer(look(dmarc=None)).startswith("YES")


# --- SPF

@pytest.mark.parametrize("spf, title", [
    (None, "SPF is missing"), ("v=spf10 -all", "SPF is missing"),
    ("v=spf1 a mx", "SPF gives no answer about other senders"),
    ("v=spf1 ?all", "SPF gives no answer about other senders"),
    ("v=spf1 all", "SPF allows the whole internet to send"),
    ("v=spf1 ptr -all", 'SPF uses "ptr"'), ("v=spf1 ipv4:192.0.2.1 -all", "SPF has an error"),
    ("v=spf1 include:gone.example -all", "SPF has an error"), (f"v=spf1 include:{D} -all", "SPF has an error")])
def test_spf_mistakes(spf, title):
    assert titles(look(spf=spf)) == [title]


def test_spf_soft_ending_and_redirect_are_fine():
    assert titles(look(spf="v=spf1 a ~all")) == []
    more = {("r.example", "TXT"): ["v=spf1 -all"]}
    assert titles(look(spf="v=spf1 redirect=r.example", more=more)) == []


def test_include_that_allows_everyone():
    more = {("open.example", "TXT"): ["v=spf1 +all"]}
    assert "SPF allows the whole internet to send" in titles(look(spf="v=spf1 include:open.example -all", more=more))


def test_lookup_limit_counts_inside_includes():
    inner = {("i.example", "TXT"): ["v=spf1 " + " ".join(f"a:h{n}.example" for n in range(8)) + " -all"]}
    assert titles(look(spf="v=spf1 a include:i.example -all", more=inner)) == []  # 1 + 1 + 8 = 10
    assert titles(look(spf="v=spf1 a mx include:i.example -all", more=inner)) == ["SPF needs too many DNS lookups"]


def test_two_records():
    assert titles(look(more={(D, "TXT"): ["v=spf1 -all", "v=spf1 a -all"]})) == ["There is more than one SPF record"]
    result = look(more={(f"_dmarc.{D}", "TXT"): [GOOD_DMARC, GOOD_DMARC]})
    assert titles(result) == ["There is more than one DMARC record"] and dc.answer(result).startswith("YES")


# --- DMARC

def test_subdomain_uses_the_main_record():
    more = {("news.shop.example", "TXT"): ["v=spf1 -all"]}
    assert dc.answer(look(more=more, domain="news.shop.example")).startswith("HARD")
    result = look(dmarc=GOOD_DMARC + "; sp=none", more=more, domain="news.shop.example")
    assert dc.answer(result).startswith("YES")


def test_weaker_subdomains_and_old_tags():
    assert titles(look(dmarc=GOOD_DMARC + "; sp=none; pct=50")) == [
        "Subdomains are less protected", 'DMARC uses "pct"']


def test_wrong_policy_word():
    assert "DMARC has an unknown policy" in titles(look(dmarc="v=DMARC1; p=rejct; rua=mailto:a@b.example"))


# --- DKIM

@pytest.mark.parametrize("bits", [1024, 2048])
def test_key_size(bits):
    assert dc.rsa_bits(key(bits)) == bits
    assert dc.rsa_bits(key(bits, serialization.PublicFormat.PKCS1)) == bits


def test_dkim_findings():
    name = (f"google._domainkey.{D}", "TXT")
    assert titles(look(more={name: [f"p={key(1024)}"]})) == ["A DKIM key is short"]
    assert titles(look(more={name: ["v=DKIM1; p=abc"]})) == ["A DKIM key cannot be read"]
    assert look(more={name: ["v=DKIM1; p="]}).records["DKIM"] == ["google: turned off"]
    assert titles(look(selectors=["mykey"])) == ["The DKIM key was not found"]
    result = look(more={name: []})
    assert titles(result) == [] and "may still exist" in result.notes[0]


# --- over a real DNS connection on this computer

ZONE = {
    (f"{D}.", "NS"): ["ns1.shop.example."], (f"{D}.", "MX"): ["0 ."],
    (f"{D}.", "TXT"): ['"v=spf1 " "-all"', '"something else"'],
    (f"_dmarc.{D}.", "TXT"): [f'"{GOOD_DMARC}"'],
}


@pytest.fixture
def server(monkeypatch):
    """A tiny DNS server. Names under broken.example get an error answer."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))

    def run():
        while True:
            try:
                data, sender = sock.recvfrom(4096)
            except OSError:
                return
            query = dns.message.from_wire(data)
            question = query.question[0]
            name, kind = question.name.to_text().lower(), dns.rdatatype.to_text(question.rdtype)
            reply = dns.message.make_response(query)
            reply.flags |= dns.flags.RA
            if name.endswith("broken.example."):
                reply.set_rcode(dns.rcode.SERVFAIL)
            elif (name, kind) in ZONE:
                reply.answer.append(dns.rrset.from_text(name, 60, "IN", kind, *ZONE[name, kind]))
            elif not any(n == name for n, _ in ZONE):
                reply.set_rcode(dns.rcode.NXDOMAIN)
            sock.sendto(reply.to_wire(), sender)

    threading.Thread(target=run, daemon=True).start()
    real = dc.Dns.__init__

    def on_test_port(self, address=None):
        real(self, address)
        self.resolver.port, self.resolver.lifetime = sock.getsockname()[1], 2
    monkeypatch.setattr(dc.Dns, "__init__", on_test_port)
    yield "127.0.0.1"
    sock.close()


def test_command_line(server, capsys):
    assert dc.main([D, "--dns-server", server, "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["records"]["SPF"] == ["v=spf1 -all"]  # joined from two pieces
    assert data["answer"].startswith("HARD") and "receives no email" in data["notes"][0]


@pytest.mark.parametrize("domain", ["missing.example", "broken.example"])
def test_no_answer_is_an_error_and_not_a_bad_mark(server, capsys, domain):
    assert dc.main([domain, "--dns-server", server]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "Could not check" in out.err


def test_records_cannot_control_the_screen():
    result = look(spf="v=spf1 +all \x1b[31m`x`")
    assert "\x1b" not in dc.to_text(result) and "`x`" not in dc.to_markdown(result)


@pytest.mark.parametrize("text, name", [("Ali@Shop.Example.", "shop.example"), ("bücher.example", "xn--bcher-kva.example")])
def test_domain_argument(text, name):
    assert dc.domain_name(text) == name
