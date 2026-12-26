#!/usr/bin/env python3
"""Can someone send fake email in the name of your domain?

The program works in three steps:
  1. look up - read the public DNS records for SPF, DKIM, DMARC and MX
  2. judge   - find mistakes, and answer the question above
  3. report  - print the answer, the problems, and the record to publish

It only reads public DNS records. It sends no email.
"""

import argparse
import base64
import json
import re
import sys
from dataclasses import dataclass, field

import dns.exception
import dns.resolver

# DNS cannot list all DKIM names, so we try the ones that big mail services use.
COMMON_SELECTORS = ["default", "dkim", "mail", "google", "selector1", "selector2", "s1", "s2",
                    "k1", "k2", "k3", "zoho", "resend", "mxvault", "protonmail", "fm1", "smtp"]
SPF_LIMIT = 10  # RFC 7208: more DNS lookups than this and the record is an error

# -------------------------------------------------------------- 1. look up


class LookupFailed(Exception):
    """DNS gave no usable answer. This is not the same as "there is no record"."""


class Dns:
    def __init__(self, server=None):
        self.resolver = dns.resolver.Resolver(configure=server is None)
        if server:
            self.resolver.nameservers = [server]
        self.resolver.lifetime = 8

    def ask(self, name, kind):
        """Return a list of answers. Empty means that DNS clearly said "no such record"."""
        try:
            answer = self.resolver.resolve(name, kind)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.exception.DNSException, ValueError) as error:
            raise LookupFailed(f"{kind} {name}: {type(error).__name__}") from error
        if kind == "TXT":  # long records come in pieces
            return [b"".join(item.strings).decode("utf-8", "replace") for item in answer]
        return [item.to_text() for item in answer]


def parents(domain):
    """mail.shop.example -> mail.shop.example, shop.example"""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def check_dns_works(dns_client, domain):
    """Every real domain has NS records. If we cannot see any, then the domain does
    not exist, or this network gives false answers. Without this check, a broken
    DNS server would look like "this company has no protection"."""
    if not any(dns_client.ask(name, "NS") for name in parents(domain)):
        raise LookupFailed(f"no NS records for {domain}. Either it does not exist, or this DNS server "
                           "does not answer everything. Try --dns-server 1.1.1.1")


def tags(text):
    """Read "v=DMARC1; p=none" into {"v": "DMARC1", "p": "none"}."""
    pairs = (part.split("=", 1) for part in text.split(";") if "=" in part)
    return {key.strip().lower(): value.strip() for key, value in pairs}


# ---------------------------------------------------------------- 2. judge

SEVERITIES = ["high", "medium", "low"]


@dataclass
class Finding:
    severity: str
    title: str
    seen: str
    fix: str


@dataclass
class Result:
    domain: str
    records: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    spf_allows_all: bool = False
    level: int = 0  # what DMARC asks for: 0 nothing, 1 spam folder, 2 reject

    def add(self, *finding):
        self.findings.append(Finding(*finding))


def spf_records(dns_client, name):
    return [t for t in dns_client.ask(name, "TXT") if re.match(r"v=spf1(\s|$)", t, re.I)]


@dataclass
class Spf:
    lookups: int = 0
    ending: str = ""  # what happens to everyone else: "-", "~", "?" or "+"
    errors: list = field(default_factory=list)
    uses_ptr: bool = False


def read_spf(dns_client, record, seen):
    """Walk through an SPF record and everything it includes."""
    spf, redirect = Spf(), ""

    def follow(target):
        spf.lookups += 1
        if "%" in target or spf.lookups > 50:
            return None  # depends on the sender, so it cannot be followed
        if target in seen:
            spf.errors.append(f"{target} is included in a circle")
            return None
        found = spf_records(dns_client, target)
        if len(found) != 1:
            spf.errors.append(f"{target} has {len(found)} SPF records, it must have one")
            return None
        inner = read_spf(dns_client, found[0], seen | {target})
        spf.lookups += inner.lookups
        spf.errors += inner.errors
        spf.uses_ptr |= inner.uses_ptr
        return inner

    for term in record.lower().split()[1:]:
        sign, body = (term[0], term[1:]) if term[0] in "+-~?" else ("+", term)
        name = re.split(r"[:/=]", body, maxsplit=1)[0]
        if name == "all":
            spf.ending = sign
            return spf  # nothing after "all" is used
        if name == "include" and ":" in body:
            inner = follow(body.split(":", 1)[1])
            if inner and inner.ending == "+" and sign == "+":
                spf.ending = "+"  # the included record already lets everyone in
                return spf
        elif name in ("a", "mx", "exists", "ptr"):
            spf.lookups += 1
            spf.uses_ptr |= name == "ptr"
        elif name == "redirect" and "=" in body:
            redirect = body.split("=", 1)[1]
        elif name not in ("ip4", "ip6") and "=" not in body:
            spf.errors.append(f'"{term}" is not a valid SPF word')
    if redirect:
        inner = follow(redirect)
        spf.ending = inner.ending if inner else ""
    return spf


def judge_spf(dns_client, result, sends_mail):
    found = spf_records(dns_client, result.domain)
    result.records["SPF"] = found
    example = "v=spf1 include:<your mail service> -all" if sends_mail else "v=spf1 -all"
    if not found:
        result.add("medium", "SPF is missing", "no v=spf1 record",
                   f"Publish one TXT record at {result.domain}: {example}")
        return
    if len(found) > 1:
        result.add("high", "There is more than one SPF record", f"{len(found)} records",
                   "Receivers treat this as an error. Join them into one record.")
        return
    spf = read_spf(dns_client, found[0], {result.domain})
    if spf.ending == "+":
        result.spf_allows_all = True
        result.add("high", "SPF allows the whole internet to send", found[0], "End the record with -all.")
    elif spf.ending in ("", "?"):
        result.add("medium", "SPF gives no answer about other senders", found[0], "End the record with -all.")
    if spf.lookups > SPF_LIMIT:
        result.add("high", "SPF needs too many DNS lookups", f"{spf.lookups}, the limit is {SPF_LIMIT}",
                   "Receivers treat this as an error. Remove services you no longer use.")
    for error in spf.errors:
        result.add("high", "SPF has an error", error, "Correct or remove this part.")
    if spf.uses_ptr:
        result.add("low", 'SPF uses "ptr"', "ptr", "The standard says not to use it. List the servers instead.")


LEVELS = {"none": 0, "quarantine": 1, "reject": 2}


def find_dmarc(dns_client, domain):
    """Look at the domain, then at its parents. The main domain's record also
    covers its subdomains. Returns (name, record texts)."""
    best = (domain, [])
    names = parents(domain)
    for name in names[:1] + names[1:][-7:]:  # RFC 9989 stops after 8 lookups
        found = [t for t in dns_client.ask(f"_dmarc.{name}", "TXT") if re.match(r"v\s*=\s*DMARC1\s*(;|$)", t)]
        if name == domain and found:
            return name, found
        if len(found) == 1:
            if tags(found[0]).get("psd") != "y":
                best = (name, found)
            if "psd" in tags(found[0]):
                break
    return best


def judge_dmarc(dns_client, result):
    name, found = find_dmarc(dns_client, result.domain)
    result.records["DMARC"] = found
    if not found:
        result.add("high", "DMARC is missing", "no v=DMARC1 record",
                   f"Publish a TXT record at _dmarc.{result.domain}: v=DMARC1; p=none; rua=mailto:<your address>  "
                   "Read the reports, then change to p=quarantine and p=reject.")
        return
    if len(found) > 1:
        result.add("high", "There is more than one DMARC record", f"{len(found)} records",
                   "Receivers ignore all of them. Keep only one.")
        return
    record = tags(found[0])
    policy = record.get("p", "none").lower()
    if name != result.domain:
        policy = record.get("sp", policy).lower()
        result.notes.append(f"{result.domain} has no DMARC record of its own, so the one at {name} is used.")
    if policy not in LEVELS:
        result.add("high", "DMARC has an unknown policy", policy, "Use none, quarantine or reject.")
    result.level = LEVELS.get(policy, 0)
    if record.get("t", "").lower() == "y" and result.level:
        result.level -= 1
        result.add("low", "DMARC is in test mode", "t=y", "Receivers go one step softer. Remove t=y when you are ready.")
    if policy == "none":
        result.add("medium", "DMARC only watches", f"policy is none at {name}",
                   "Fake mail is still delivered. After reading the reports, change to p=quarantine, then p=reject.")
    if name == result.domain and result.level and LEVELS.get(record.get("sp", policy).lower(), 0) < result.level:
        result.add("medium", "Subdomains are less protected", f"sp={record['sp']}", "Remove sp, or make it as strict as p.")
    if "rua" not in record:
        result.add("low", "Nobody gets the DMARC reports", "no rua", "Add rua=mailto:<your address>.")
    if "pct" in record:
        result.add("low", 'DMARC uses "pct"', f"pct={record['pct']}",
                   "It was removed from the standard in 2026 (RFC 9989). Delete it.")


def read_der(data):
    """Read one block of a key file. Returns (type, content, rest)."""
    kind, size, start = data[0], data[1], 2
    if size & 0x80:
        count = size & 0x7F
        size, start = int.from_bytes(data[2:2 + count], "big"), 2 + count
    return kind, data[start:start + size], data[start + size:]


def rsa_bits(key):
    """Size of a public RSA key in bits, or None if it cannot be read."""
    try:
        _, body, _ = read_der(base64.b64decode(re.sub(r"\s", "", key), validate=True))
        kind, first, rest = read_der(body)
        if kind == 0x30:  # the usual form: a label, then the key inside another block
            _, bits, _ = read_der(rest)
            _, body, _ = read_der(bits[1:])
            kind, first, _ = read_der(body)
        return int.from_bytes(first, "big").bit_length() if kind == 0x02 else None
    except (ValueError, IndexError):
        return None


def judge_dkim(dns_client, result, selectors):
    found = {}
    for selector in dict.fromkeys(selectors + COMMON_SELECTORS):
        for text in dns_client.ask(f"{selector}._domainkey.{result.domain}", "TXT"):
            record = tags(text)
            if "p" in record and record.get("v", "DKIM1") == "DKIM1":
                found[selector] = record
    result.records["DKIM"] = [f"{s}: {r.get('k', 'rsa')} key" if r["p"] else f"{s}: turned off" for s, r in found.items()]
    for selector in selectors:
        if selector not in found:
            result.add("medium", "The DKIM key was not found", selector, "Check the name in your mail service.")
    if not found and not selectors:
        result.notes.append("No DKIM key under the common names. It may still exist: open the source of an email "
                            "you sent, find s= in DKIM-Signature, and use --selector with it.")
    for selector, record in found.items():
        if not record["p"] or record.get("k", "rsa") != "rsa":
            continue
        bits = rsa_bits(record["p"])
        if bits is None:
            result.add("medium", "A DKIM key cannot be read", selector, "Copy the key again from your mail service.")
        elif bits < 2048:
            result.add("high" if bits < 1024 else "low", "A DKIM key is short", f"{selector}: {bits} bits",
                       "Create a new key with 2048 bits.")


def check(dns_client, domain, selectors=()):
    check_dns_works(dns_client, domain)
    result = Result(domain)
    mx = dns_client.ask(domain, "MX")
    result.records["MX"] = mx
    no_mail = not mx or all(item.split()[-1] == "." for item in mx)
    if no_mail:
        result.notes.append("This domain receives no email. If it also sends none, use exactly: "
                            "v=spf1 -all  and  v=DMARC1; p=reject")
    judge_spf(dns_client, result, not no_mail)
    judge_dmarc(dns_client, result)
    judge_dkim(dns_client, result, list(selectors))
    result.findings.sort(key=lambda f: SEVERITIES.index(f.severity))
    return result


def answer(result):
    if result.spf_allows_all:
        return "YES, EASILY. SPF accepts every sender, so fake mail passes the checks."
    if result.level == 2:
        return "HARD. Receivers are asked to reject fake mail."
    if result.level == 1:
        return "PARTLY. Fake mail should land in the spam folder."
    return "YES, EASILY. Nothing asks receivers to stop fake mail."


# --------------------------------------------------------------- 3. report


def clean(text):
    """DNS records belong to the checked domain, so treat them as untrusted text."""
    return "".join(c if c.isprintable() and c != "`" else "?" for c in str(text))[:300]


def to_text(result):
    lines = [f"Can someone fake email from {result.domain}?", answer(result), ""]
    for kind, records in result.records.items():
        lines += [f"  {kind:<6}{clean(item)}" for item in records] or [f"  {kind:<6}none found"]
    for f in result.findings:
        lines += ["", f"[{f.severity.upper()}] {f.title}", f"  seen  {clean(f.seen)}", f"  fix   {f.fix}"]
    lines += [""] * bool(result.notes) + [f"Note: {note}" for note in result.notes]
    return "\n".join(lines) + "\n"


def to_markdown(result):
    lines = [f"# Email protection of {result.domain}", "", f"**Can someone fake email from it?** {answer(result)}", ""]
    for kind, records in result.records.items():
        lines += [f"- {kind}: `{clean(item)}`" for item in records] or [f"- {kind}: none found"]
    for number, f in enumerate(result.findings, 1):
        lines += ["", f"## {number}. {f.title}", "", f"- Severity: {f.severity}", f"- Seen: `{clean(f.seen)}`",
                  f"- Fix: `{f.fix}`"]
    lines += [""] * bool(result.notes) + [f"- Note: {note}" for note in result.notes]
    return "\n".join(lines) + "\n"


def to_json(result):
    return json.dumps({"domain": result.domain, "answer": answer(result), "records": result.records,
                       "findings": [vars(f) for f in result.findings], "notes": result.notes}, indent=2) + "\n"


FORMATS = {"text": to_text, "markdown": to_markdown, "json": to_json}


def domain_name(text):
    text = text.strip().lower().rstrip(".").rpartition("@")[2]
    try:
        text = text.encode("idna").decode()
    except UnicodeError as error:
        raise argparse.ArgumentTypeError("this is not a domain name") from error
    if not re.fullmatch(r"([a-z0-9_]([a-z0-9_-]*[a-z0-9])?\.)+[a-z0-9-]{2,}", text):
        raise argparse.ArgumentTypeError("write a domain name, for example example.com")
    return text


def main(argv=None):
    cli = argparse.ArgumentParser(description="Can someone send fake email in the name of your domain?")
    cli.add_argument("domain", type=domain_name, help="for example example.com")
    cli.add_argument("--selector", action="append", default=[], help="name of your DKIM key, can be repeated")
    cli.add_argument("--dns-server", help="IP address of the DNS server to ask, for example 1.1.1.1")
    cli.add_argument("--format", choices=FORMATS, default="text")
    args = cli.parse_args(argv)
    try:
        result = check(Dns(args.dns_server), args.domain, args.selector)
    except (LookupFailed, ValueError, dns.exception.DNSException) as error:
        print(f"Could not check: {error}", file=sys.stderr)
        return 2
    sys.stdout.write(FORMATS[args.format](result))
    return 1 if any(f.severity != "low" for f in result.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
