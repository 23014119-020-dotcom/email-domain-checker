# Email Domain Checker

Can someone send fake email in the name of your company? Give this tool a domain and it
answers **HARD**, **PARTLY** or **YES, EASILY**, and then says what to publish to fix it.

## The problem

Email itself does not check who the sender is. Three DNS records do: SPF, DKIM and DMARC. Many
companies have the first one and believe they are safe. But SPF alone does not protect the
address that people see. Without a DMARC policy, a fake invoice from `accounts@your-company`
can still arrive.

## Try it

You need Python 3.11 or newer.

```bash
pip install -r requirements.txt
python domain_checker.py example.com
```

Example output, for a made-up domain:

```text
Can someone fake email from shop.example?
YES, EASILY. Nothing asks receivers to stop fake mail.

  MX    10 mx.shop.example.
  SPF   v=spf1 a mx ~all
  DMARC v=DMARC1; p=none
  DKIM  google: rsa key

[MEDIUM] DMARC only watches
  seen  policy is none at shop.example
  fix   Fake mail is still delivered. After reading the reports, change to p=quarantine, then p=reject.

[LOW] Nobody gets the DMARC reports
  seen  no rua
  fix   Add rua=mailto:<your address>.
```

| Option | Meaning |
| --- | --- |
| `--selector NAME` | the name of your DKIM key, if the tool does not find it |
| `--dns-server 1.1.1.1` | ask this DNS server instead of the one of your network |
| `--format text`, `markdown` or `json` | output style |

Exit code: 0 fine or only small remarks, 1 problems found, 2 the check could not run.

It only reads public DNS records, the same ones every mail server reads. It sends no email.

## What it checks

- **SPF**: missing, more than one, open to everyone (`+all`), no clear ending, spelling mistakes,
  broken or circular includes, `ptr`, and more than 10 DNS lookups
- **DMARC**: missing, more than one, `p=none`, test mode, weaker subdomains, no reports. It follows
  [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html), the 2026 version of the standard, where
  `pct` was removed and `t` was added
- **DKIM**: keys that are short, unreadable or turned off
- **Open SPF beats strict DMARC**: with `+all`, fake mail passes even if DMARC says `reject`

## "No record" and "no answer" are different

While testing, one network's DNS server answered some questions and wrongly said that other
records did not exist. A simple tool would have reported "this company has no protection". This
one first checks that the domain's NS records are visible, which every real domain has. If not,
it stops with an error and gives no result.

## Limits

- DNS cannot list DKIM keys. The tool tries common names. "Not found" does not mean "missing".
- "HARD" is about fake mail that uses **exactly** this domain. Look-alike domains and stolen
  accounts are a different problem.
- Each receiver decides for itself. DMARC is a request, not a command.
- It does not check MTA-STS, TLS reports or BIMI, and SPF macros are not followed.
- Moving to `p=reject` too fast can block your own mail. Read the reports first.

## Tests

```bash
pip install pytest cryptography
python -m pytest
```

They use made-up records and a small DNS server on the same computer, so no internet is needed.

## How it was built

Built with help from an AI assistant (Claude).

## Copyright

Copyright 2026 Muhammad Qasim Imtiaz. All rights reserved.
