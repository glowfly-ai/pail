#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Turn a robot configuration folder of enforce mode into one of observe mode.

    observe_config.py --config DIR --keystore-private DIR [--driver-enclave NAME]

Observe mode is for evaluation: the base driver reads the commands itself, and the gate judges and records them and
holds nothing back. Two things differ from the folder of enforce mode, and this tool makes exactly those two:

  1. policy.yaml says `gate_mode: observe`;
  2. the permission document of the base driver's enclave also allows it to subscribe the command topic
     (`rt/cmd_vel`), signed again with the keystore's permissions CA.

--config            the folder `issuer_host.sh robot-config` has just written; only this folder is changed
--keystore-private  sros2_keystore/private of the operator's state folder (the key of the permissions CA); read only
--driver-enclave    the enclave of the base driver (default: driver; `a/b` for the enclave /a/b). The tool takes
                    the name at its word: it checks that the enclave subscribes the bridge output, which the base
                    driver of the enforce chain does, but another enclave may do so too.

The permission that lets the base read the commands unfiltered is made in the folder this tool changes: the
operator's keystore keeps the permission of enforce mode, and the tool refuses to work on a folder that holds the
keystore's private part. `pail-setup install` refuses the folder for enforce mode (SC-16) and asks for
--accept-observe for observe mode (SC-15).

Exit status: 0 done, 2 refused (one line OBSERVE_CONFIG_REFUSED: <reason>), 64 usage. After a refusal the folder is
as it was, with one exception that is said in the line: when the policy was already replaced and a permission file
could not be, the folder holds an observe policy with the permission of enforce mode (the harmless half: a robot
set up from it does not move).
"""
import argparse
import fnmatch
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

COMMAND_TOPIC = 'rt/cmd_vel'
BRIDGE_OUTPUT = 'rt/drive_cmd_vel'
# the one form of the key this tool reads and writes: at the start of a line, unquoted, the colon right behind it
MODE_LINE = re.compile(r'^gate_mode:[ \t]*(.*?)[ \t]*(?:#.*)?$', re.M)
# any other way a top-level key gate_mode can be written (quoted, a space before the colon)
MODE_KEY_ANY = re.compile(r'^["\']?gate_mode["\']?[ \t]*:', re.M)
NAME = re.compile(r'^[A-Za-z0-9._-]+$')
BOM = '\ufeff'


class Refused(Exception):
    pass


def read_exact(path):
    """The text of a file with its line endings as they are (no translation), UTF-8."""
    try:
        with open(path, encoding='utf-8', newline='') as f:
            return f.read()
    except UnicodeDecodeError:
        raise Refused('%s is not UTF-8 text' % path)


def observe_policy(text):
    """policy.yaml with one `gate_mode: observe` line. A policy that names another mode is not rewritten: which mode a
    robot runs in is the operator's decision. Forms of the key this tool does not read (quoted, a space before the
    colon), a byte order mark, a second document and a bare carriage return are refused: appending a line to such a
    file would leave it to the YAML reader which line counts."""
    if text.startswith(BOM):
        raise Refused('policy.yaml starts with a byte order mark')
    if re.search(r'\r(?!\n)', text):
        raise Refused('policy.yaml holds a carriage return that is not followed by a line feed')
    if re.search(r'^(---|\.\.\.)[ \t]*\r?$', text.split('\n', 1)[1] if '\n' in text else '', re.M):
        raise Refused('policy.yaml holds a document marker (--- or ...) after its first line')
    first = next((l for l in text.splitlines() if l.strip() and not l.lstrip().startswith('#') and l.strip() != '---'), '')
    if first.lstrip().startswith('{'):
        raise Refused('policy.yaml is written as one flow mapping')
    found = MODE_LINE.findall(text)
    if len(MODE_KEY_ANY.findall(text)) != len(found):
        raise Refused('policy.yaml names gate_mode in a form this tool does not rewrite (quoted, or a space before the colon)')
    if len(found) > 1:
        raise Refused('policy.yaml names gate_mode %d times' % len(found))
    if found:
        value = found[0].rstrip('\r').strip('"\'')
        if value != 'observe':
            raise Refused('policy.yaml already says gate_mode: %s; remove that line or make the folder with --mode enforce' % (value or '(empty)'))
        return text
    ending = '\r\n' if '\r\n' in text else '\n'
    return text.rstrip('\r\n') + ending + 'gate_mode: observe' + ending


def elements(root):
    """Every element as (path of (tag, index among its siblings), attributes, text): the structure of a document."""
    out = []

    def walk(el, path):
        out.append((path, tuple(sorted(el.attrib.items())), (el.text or '').strip()))
        for i, child in enumerate(el):
            walk(child, path + ((child.tag, i),))
    walk(root, ((root.tag, 0),))
    return out


def subscribe_topics(root):
    """[(the <topics> element, its topic texts)] of every subscribe rule of every allow rule of every grant."""
    return [(topics, [(t.text or '').strip() for t in topics.findall('topic')])
            for grant in root.iter('grant') for rule in grant.findall('allow_rule')
            for sub in rule.findall('subscribe') for topics in sub.findall('topics')]


def observe_permissions(text, enclave):
    """The permission document with one more subscribe topic, the command topic, on the line before the bridge output
    and with its indentation. The edit is a line put into the text (the document is not re-serialised, so the bytes
    ros2 security wrote stay); what it did is then read back from the XML: exactly one element more, a <topic> with
    the command topic, among the subscribe topics of the allow rule that holds the bridge output."""
    try:
        before = ET.fromstring(text)
    except ET.ParseError as e:
        raise Refused('enclave %s: the permission document is not XML: %s' % (enclave, e))
    rules = subscribe_topics(before)
    holding = [topics for topics, names in rules if BRIDGE_OUTPUT in names]
    if len(holding) != 1 or sum(names.count(BRIDGE_OUTPUT) for _, names in rules) != 1:
        raise Refused('enclave %s: the permission subscribes %s %d time(s) in its allow rules, expected exactly once: the base '
                      'driver of the enforce chain reads the bridge output' % (enclave, BRIDGE_OUTPUT, sum(names.count(BRIDGE_OUTPUT) for _, names in rules)))
    for _, names in rules:
        for pattern in names:
            if fnmatch.fnmatchcase(COMMAND_TOPIC, pattern):
                raise Refused('enclave %s: the permission of enforce mode already allows subscribing %s (%s); the keystore of '
                              'enforce mode must not hold that grant (the base would read the commands unfiltered)' % (enclave, COMMAND_TOPIC, pattern))
    for grant in before.iter('grant'):
        if (grant.findtext('default') or '').strip().upper() == 'ALLOW':
            raise Refused('enclave %s: a grant of the permission has the default ALLOW, which already allows subscribing %s' % (enclave, COMMAND_TOPIC))
    line = re.compile(r'^([ \t]*)<topic>%s</topic>[ \t]*(\r?\n)' % re.escape(BRIDGE_OUTPUT), re.M)
    hits = list(line.finditer(text))
    if not hits:
        raise Refused('enclave %s: no line of the permission document holds <topic>%s</topic> by itself' % (enclave, BRIDGE_OUTPUT))
    made = None
    for m in hits:      # a comment or a deny rule may hold the same line: the one whose result has the right structure counts
        candidate = text[:m.start()] + '%s<topic>%s</topic>%s' % (m.group(1), COMMAND_TOPIC, m.group(2)) + text[m.start():]
        try:
            after = ET.fromstring(candidate)
        except ET.ParseError:
            continue
        gained = [topics for topics, names in subscribe_topics(after) if COMMAND_TOPIC in names]
        if (len(gained) == 1 and BRIDGE_OUTPUT in [(t.text or '').strip() for t in gained[0].findall('topic')]
                and len(elements(after)) == len(elements(before)) + 1):
            removed = ET.fromstring(candidate)
            for topics, names in subscribe_topics(removed):
                for t in topics.findall('topic'):
                    if (t.text or '').strip() == COMMAND_TOPIC:
                        topics.remove(t)
            if elements(removed) == elements(before):
                made = candidate
                break
    if made is None:
        raise Refused('enclave %s: the command topic could not be added as exactly one subscribe topic beside %s' % (enclave, BRIDGE_OUTPUT))
    return made


def run(*args):
    return subprocess.run(list(args), capture_output=True)


def sign(document, cert, key, out):
    """S/MIME, clear text, detached: the form `ros2 security create_permission` writes."""
    r = run('openssl', 'smime', '-sign', '-text', '-md', 'sha256', '-in', str(document), '-signer', str(cert), '-inkey', str(key), '-out', str(out))
    if r.returncode != 0:
        raise Refused('signing with the permissions CA failed (is %s the key of %s?): %s' % (key, cert, r.stderr.decode(errors='replace').strip()[-200:]))


def verified(p7s, cert):
    # -purpose any: the permissions CA of a ros2 keystore is marked for certificate signing only
    r = run('openssl', 'smime', '-verify', '-purpose', 'any', '-text', '-in', str(p7s), '-CAfile', str(cert))
    return r.stdout if r.returncode == 0 else None


def inside(path, folder):
    try:
        path.resolve().relative_to(folder.resolve())
        return True
    except ValueError:
        return False


def make(config, private, enclave):
    policy = config / 'policy.yaml'
    folder = config / 'sros2_keystore/enclaves' / enclave
    document, signed = folder / 'permissions.xml', folder / 'permissions.p7s'
    key = private / 'permissions_ca.key.pem'
    if not policy.is_file():
        raise Refused('no policy.yaml in %s' % config)
    if (config / 'sros2_keystore/private').exists() or inside(private, config):
        raise Refused('%s holds the private part of a keystore: it is the operator\'s state folder, not a robot configuration folder. '
                      'Make a robot folder with `issuer_host.sh robot-config DIR --mode observe`' % config)
    if not folder.is_dir():
        raise Refused('no enclave %s in %s (name the base driver\'s enclave with --driver-enclave)' % (enclave, config / 'sros2_keystore/enclaves'))
    if not inside(folder, config):
        raise Refused('enclave %s is a link that leaves %s' % (enclave, config))
    # the certificate a participant of this enclave checks its permission with; the keystore's own copy otherwise
    cert = folder / 'permissions_ca.cert.pem'
    if not cert.is_file():
        cert = config / 'sros2_keystore/public/permissions_ca.cert.pem'
    for needed in (document, signed, cert):
        if not needed.is_file():
            raise Refused('missing %s' % needed)
    if not key.is_file():
        raise Refused('missing %s: the key of the permissions CA (permissions_ca) signs the changed permission' % key)
    old_policy = read_exact(policy)
    new_policy = observe_policy(old_policy)
    new_document = observe_permissions(read_exact(document), enclave)
    # Everything is made aside and checked. Then the policy is moved into place first and the permission after it:
    # should a move fail in between, the folder says observe and holds the permission of enforce mode.
    with tempfile.TemporaryDirectory(dir=str(folder)) as scratch:
        scratch = Path(scratch)
        with open(scratch / 'permissions.xml', 'w', encoding='utf-8', newline='') as f:
            f.write(new_document)
        sign(scratch / 'permissions.xml', cert, key, scratch / 'permissions.p7s')
        body = verified(scratch / 'permissions.p7s', cert)
        if body is None:
            raise Refused('the new signature does not verify with %s (is %s the key of that certificate?)' % (cert, key))
        if body.decode('utf-8', errors='replace').replace('\r\n', '\n') != new_document.replace('\r\n', '\n'):
            raise Refused('the signed text is not the changed permission document')
        with open(scratch / 'policy.yaml', 'w', encoding='utf-8', newline='') as f:
            f.write(new_policy)
        for made, target in ((scratch / 'policy.yaml', policy), (scratch / 'permissions.xml', document), (scratch / 'permissions.p7s', signed)):
            os.chmod(made, target.stat().st_mode & 0o777)
        try:
            os.replace(scratch / 'policy.yaml', policy)
        except OSError as e:
            raise Refused('policy.yaml could not be replaced: %s' % e)
        try:
            os.replace(scratch / 'permissions.xml', document)
            os.replace(scratch / 'permissions.p7s', signed)
        except OSError as e:
            raise Refused('the policy now says gate_mode: observe but a permission file could not be replaced (%s): the folder is '
                          'not usable; make it again' % e)


def enclave_name(name):
    parts = name.split('/')
    return bool(name) and all(NAME.match(p) and p not in ('.', '..') for p in parts)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='observe_config.py', add_help=True, description='Make a robot configuration folder one of observe mode.')
    ap.add_argument('--config')
    ap.add_argument('--keystore-private')
    ap.add_argument('--driver-enclave', default='driver')
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 64
    if not a.config or not a.keystore_private or not enclave_name(a.driver_enclave):
        ap.print_usage(sys.stderr)
        return 64
    config = Path(a.config)
    try:
        make(config, Path(a.keystore_private), a.driver_enclave)
    except (Refused, OSError) as e:
        print('OBSERVE_CONFIG_REFUSED: %s' % e)
        return 2
    print('OBSERVE_CONFIG %s — policy gate_mode: observe; enclave %s may subscribe %s (permissions signed with the keystore\'s permissions CA)'
          % (config, a.driver_enclave, COMMAND_TOPIC))
    return 0


if __name__ == '__main__':
    sys.exit(main())
