# SessionLayer test node - a real OpenSSH server on slim Debian 13 (trixie).
#
# A controllable, port-mappable sshd for end-to-end and integration tests
# (certificate auth against a session CA, SFTP and SCP, command exec, X11
# forwarding, node-local sshd logs), so no test relies on the host's ssh. The
# workspace's testing/docker/sshd/ holds the source; every repository and the
# docker-compose dev stack use this file unchanged. Keep the copies identical.
#
# Certificate auth: the node trusts ONLY the session CA, via TrustedUserCAKeys.
# Inject the CA public key at runtime with -e TRUSTED_USER_CA="<openssh public
# key line>" (or bind-mount /etc/ssh/trusted_user_ca.pub). The presented user
# certificate must carry a principal matching the login user (deploy|dba).
#
# The base is debian:13-slim pinned by the digest of its multi-platform index and
# pulled from the project's mirror, ghcr.io/sessionlayer/mirror, so a moved or
# deleted tag upstream cannot change or break what the tests run. To move it, add
# the new digest to Gateway's .github/mirror-images.txt first. Testcontainers
# cannot parse a reference with both a tag and a digest when it pre-pulls a base
# image: it logs a warning and the build pulls it.
FROM ghcr.io/sessionlayer/mirror:debian-13-slim-8aa5a7bf5a19@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server \
      openssh-client \
      ca-certificates \
      xauth \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 # Dedicated non-root login accounts = the RBAC-resolved Linux principals.
 # -p '*' => no password login, but the account is NOT locked ('!'), so OpenSSH
 # (UsePAM no) still permits certificate/pubkey auth. A locked '!' account is
 # refused with "account is locked" even for valid certs.
 && useradd --create-home --shell /bin/bash -p '*' deploy \
 && useradd --create-home --shell /bin/bash -p '*' dba \
 && passwd --lock root \
 # Placeholder trusted-CA file, filled in at runtime by the entrypoint.
 && touch /etc/ssh/trusted_user_ca.pub \
 && chmod 644 /etc/ssh/trusted_user_ca.pub

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh \
 && /usr/sbin/sshd -t -f /etc/ssh/sshd_config || true

EXPOSE 22
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
