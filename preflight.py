"""Offline, read-only preflight for self-declared agent skill metadata."""
import argparse
import json
import ipaddress
import re
import sys
from urllib.parse import urlsplit

MAX_BYTES = 32_768
NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}\Z')
VERSION = re.compile(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z')
SHA = re.compile(r'[0-9a-fA-F]{64}\Z')
HOST = re.compile(r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\Z')
REQUIRED = {'name','version','source','sha256','capabilities'}
KNOWN = {'read_workspace','write_workspace','network','external_write','shell_execute','credential_access','financial_action','browser_interact'}
ELEVATED = KNOWN - {'read_workspace'}


def _unique(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def _source(value):
    if not isinstance(value,str) or len(value)>2048 or re.search(r'[\x00-\x20\x7f\\]',value):
        return False
    try:
        url=urlsplit(value)
        host=url.hostname or ''
        if url.scheme!='https' or url.username is not None or url.password is not None or url.query or url.fragment or url.port is not None:
            return False
        try:
            ipaddress.ip_address(host)
            return False
        except ValueError:
            pass
        return bool(HOST.fullmatch(host)) and not host.lower().endswith(('.local','.localhost','.internal','.lan','.home'))
    except ValueError:
        return False


def inspect(raw):
    reasons=[]
    def result(decision):
        return {'decision':decision,'authorization_granted':False,'reasons':reasons}
    if not isinstance(raw,str) or len(raw)>MAX_BYTES:
        reasons.append('INPUT_LIMIT');return result('BLOCK')
    try:
        if len(raw.encode('utf-8'))>MAX_BYTES:
            reasons.append('INPUT_LIMIT');return result('BLOCK')
        row=json.loads(raw,object_pairs_hook=_unique)
    except (ValueError,RecursionError,UnicodeError):
        reasons.append('INVALID_JSON');return result('BLOCK')
    if not isinstance(row,dict) or set(row)!=REQUIRED:
        reasons.append('EXACT_FIELDS_REQUIRED');return result('BLOCK')
    for key,pattern,reason in [('name',NAME,'INVALID_NAME'),('version',VERSION,'EXACT_VERSION_REQUIRED'),('sha256',SHA,'INVALID_DIGEST')]:
        if not isinstance(row[key],str) or not pattern.fullmatch(row[key]):
            reasons.append(reason)
    if not _source(row['source']):reasons.append('INVALID_SOURCE_URL')
    capabilities=row['capabilities']
    if not isinstance(capabilities,list) or not capabilities or len(capabilities)>len(KNOWN) or not all(isinstance(c,str) and c in KNOWN for c in capabilities):
        reasons.append('UNDECLARED_OR_UNKNOWN_CAPABILITY')
    elif len(set(capabilities))!=len(capabilities):
        reasons.append('DUPLICATE_CAPABILITY')
    if reasons:return result('BLOCK')
    if ELEVATED.intersection(capabilities):
        reasons.append('SENSITIVE_CAPABILITY_DECLARED');return result('ELEVATED_REVIEW_REQUIRED')
    reasons.append('INDEPENDENT_REVIEW_REQUIRED');return result('REVIEW_REQUIRED')


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('manifest')
    args=p.parse_args(argv)
    try:
        with open(args.manifest,'rb') as f:raw=f.read(MAX_BYTES+1).decode('utf-8')
    except (OSError,UnicodeError):
        print('Cannot read UTF-8 manifest',file=sys.stderr);return 2
    result=inspect(raw)
    print(json.dumps(result,sort_keys=True))
    return 1 if result['decision']=='BLOCK' else 0


if __name__=='__main__':raise SystemExit(main())
