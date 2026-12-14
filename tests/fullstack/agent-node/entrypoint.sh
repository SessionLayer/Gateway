#!/bin/sh
# The agent binary + bootstrap CA are docker-cp'd into /agent by run.sh; the join material
# and endpoints come from env.
#
# The agent runs as non-root `deploy` and so cannot read the node host key: host identity is
# anchored out-of-band (run.sh generates the key, places it in the container before start and
# registers it as the pinned anchor). It dials OUT and splices each dial-back to
# AGENT_SPLICE_ADDR, read from its own config, never the wire. Default is this container's :22;
# run.sh overrides it with the port it started this node's sshd on, so the target is one the
# harness created, not whatever answers on 22.
#
# AGENT_JOIN_METHOD picks the join: `token` (AGENT_JOIN_TOKEN), `oidc` (a workload token at
# /agent/join/oidc.jwt) or `mtls` (operator certificate and key at /agent/join/operator.{pem,key}).
# Without AGENT_GATEWAY_ENDPOINT the agent runs identity-only. Its exit status lands in
# /agent/agent.exit: the code is how it says "terminal, do not restart" (3: locked as a clone).
set -eu

if [ -n "${AGENT_NODE_NAME:-}" ] && [ -x /agent/sessionlayer-agent ]; then
	# The data-dir must exist BEFORE the agent starts: Tier-0 hardening opens it to build the
	# Landlock ruleset, and a missing directory aborts startup.
	mkdir -p /agent/data
	chown -R deploy /agent 2>/dev/null || true
	rm -f /agent/agent.exit
	case "${AGENT_JOIN_METHOD:-token}" in
	token) join="--join-method token --join-token '${AGENT_JOIN_TOKEN:-}'" ;;
	oidc) join="--join-method oidc --join-token-file /agent/join/oidc.jwt" ;;
	mtls) join="--join-method mtls --operator-cert-file /agent/join/operator.pem --operator-key-file /agent/join/operator.key" ;;
	*)
		echo "unknown AGENT_JOIN_METHOD '${AGENT_JOIN_METHOD}'" >/agent/agent.log
		exit 64
		;;
	esac
	gateway=""
	if [ -n "${AGENT_GATEWAY_ENDPOINT:-}" ]; then
		gateway="--gateway-endpoint '${AGENT_GATEWAY_ENDPOINT}' --gateway-server-name '${AGENT_GATEWAY_SERVER_NAME}'"
	fi
	# Retries with backoff, so starting before sshd is listening is fine.
	(
		set +e
		su deploy -s /bin/sh -c "RUST_LOG=${AGENT_LOG:-info} exec /agent/sessionlayer-agent run \
			--node-name '${AGENT_NODE_NAME}' \
			${join} \
			--cp-endpoint '${AGENT_CP_ENDPOINT}' \
			--cp-server-name '${AGENT_CP_SERVER_NAME:-controlplane}' \
			--bootstrap-ca-file /agent/ca.pem \
			${gateway} \
			--splice-addr '${AGENT_SPLICE_ADDR:-127.0.0.1:22}' \
			--data-dir /agent/data" >/agent/agent.log 2>&1
		echo "$?" >/agent/agent.exit
	) &
fi

exec /usr/local/bin/entrypoint.sh "$@"
