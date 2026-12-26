import copy,json,unittest
from preflight import inspect

GOOD = {'name':'example-skill','version':'1.0.0','source':'https://example.org/project','sha256':'a'*64,'capabilities':['read_workspace']}

def run(**changes):
    return inspect(json.dumps({**GOOD,**changes}))

class PreflightTests(unittest.TestCase):
    def test_read_only_needs_review(self):
        self.assertEqual(run()['decision'],'REVIEW_REQUIRED')
    def test_external_write_is_sensitive(self):
        self.assertEqual(run(capabilities=['external_write'])['decision'],'ELEVATED_REVIEW_REQUIRED')
    def test_unknown_capability_blocks(self):
        self.assertEqual(run(capabilities=['magic'])['decision'],'BLOCK')
    def test_unspecified_capability_blocks(self):
        self.assertEqual(run(capabilities=[])['decision'],'BLOCK')
    def test_duplicate_capability_blocks(self):
        self.assertEqual(run(capabilities=['network','network'])['decision'],'BLOCK')
    def test_bad_artifact_digest_blocks(self):
        self.assertEqual(run(sha256='abc')['decision'],'BLOCK')
    def test_non_https_source_blocks(self):
        self.assertEqual(run(source='http://example.org')['decision'],'BLOCK')
    def test_userinfo_rejected(self):
        self.assertEqual(run(source='https://user:pass@example.org')['decision'],'BLOCK')
    def test_query_fragment_rejected(self):
        self.assertEqual(run(source='https://example.org/repo?secret=secret')['decision'],'BLOCK')
        self.assertEqual(run(source='https://example.org/repo#main')['decision'],'BLOCK')
    def test_local_host_rejected(self):
        self.assertEqual(run(source='https://localhost/dev')['decision'],'BLOCK')
        self.assertEqual(run(source='https://127.0.0.1/dev')['decision'],'BLOCK')
    def test_unknown_field_rejected(self):
        self.assertEqual(run(approved=True)['decision'],'BLOCK')
    def test_duplicate_json_key(self):
        self.assertEqual(inspect('{"name":"a","name":"b"}')['decision'],'BLOCK')
    def test_not_json(self):
        self.assertEqual(inspect('oops')['decision'],'BLOCK')
    def test_missing_fields(self):
        self.assertEqual(inspect('{}')['decision'],'BLOCK')
    def test_high_risk_shell(self):
        self.assertEqual(run(capabilities=['read_workspace','shell_execute'])['decision'],'ELEVATED_REVIEW_REQUIRED')
    def test_no_approval_even_when_well_formed(self):
        self.assertIs(run()['authorization_granted'],False)
    def test_invalid_version(self):
        self.assertEqual(run(version='latest')['decision'],'BLOCK')
    def test_no_secret_echo(self):
        self.assertNotIn('SUPERSECRET',json.dumps(run(source='https://a:SUPERSECRET@example.org')))

if __name__=='__main__': unittest.main()
