TESTS = ssh-agent-test \
	sigsum-key-ed25519-test sigsum-key-mldsa44-test sign-agent-test \
	keyhash-test keyhex-test key-vkey-test \
	help-msg-test version-msg-test \
	token-record-test token-create-raw-test token-create-header-test \
	sigsum-submit-test sigsum-submit-batch-test \
	sigsum-submit-namedpolicy-test \
	sigsum-monitor-test \
	sigsum-monitor-namedpolicy-test \
	policyinpubkey-test \
	sigsum-policy-test \
	witness-add-checkpoint-test \
	sigsum-submit-witness-test \
	sigsum-submit-vkey-test

all:

check:
	./run-tests $(TESTS)

shellcheck:
	shellcheck $(TESTS)

clean:
	rm -rf bin test.*

.PHONY: all check clean
