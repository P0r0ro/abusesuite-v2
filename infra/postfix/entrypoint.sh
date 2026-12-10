#!/bin/sh
# AbuseSuite outbound mail relay.
#
#  MAIL_HOSTNAME              FQDN used in HELO, e.g. abusesuite.corp.example
#  MAIL_ALLOWED_NETWORKS      who may submit (default: the compose subnet)
#  ALLOWED_RECIPIENT_DOMAINS  comma list; mail to any other domain is rejected
#  RELAYHOST                  optional smarthost, e.g. [smtp.corp.example]:25
#  RELAYHOST_USER / RELAYHOST_PASSWORD   optional SASL credentials for it
#  RELAYHOST_TLS              may (default) | encrypt
set -eu

: "${MAIL_HOSTNAME:?set MAIL_HOSTNAME}"
: "${ALLOWED_RECIPIENT_DOMAINS:?set ALLOWED_RECIPIENT_DOMAINS (e.g. corp.example)}"
NETS="${MAIL_ALLOWED_NETWORKS:-172.31.250.0/24}"

postconf -e \
  "myhostname=${MAIL_HOSTNAME}" \
  "myorigin=\$myhostname" \
  "mydestination=" \
  "local_transport=error:local delivery disabled" \
  "inet_interfaces=all" \
  "inet_protocols=ipv4" \
  "mynetworks=127.0.0.0/8 ${NETS}" \
  "smtpd_client_restrictions=permit_mynetworks, reject" \
  "smtpd_relay_restrictions=check_recipient_access regexp:/etc/postfix/allowed_recipients, reject" \
  "smtpd_recipient_restrictions=permit_mynetworks, reject" \
  "smtpd_banner=\$myhostname ESMTP" \
  "disable_vrfy_command=yes" \
  "message_size_limit=10485760" \
  "smtp_tls_security_level=${RELAYHOST_TLS:-may}" \
  "smtp_tls_CAfile=/etc/ssl/certs/ca-certificates.crt" \
  "smtp_tls_loglevel=1" \
  "maximal_queue_lifetime=2d" \
  "bounce_queue_lifetime=2d" \
  "maillog_file=/dev/stdout" \
  "compatibility_level=3.6"

# Recipient allowlist: only the company's own domains.
: > /etc/postfix/allowed_recipients
echo "$ALLOWED_RECIPIENT_DOMAINS" | tr ',' '\n' | while read -r d; do
  d="$(echo "$d" | tr -d ' ' | sed 's/\./\\./g')"
  [ -n "$d" ] && echo "/@${d}\$/ OK" >> /etc/postfix/allowed_recipients
done
echo "/./ REJECT recipient domain not allowed by this relay" >> /etc/postfix/allowed_recipients

if [ -n "${RELAYHOST:-}" ]; then
  postconf -e "relayhost=${RELAYHOST}"
  if [ -n "${RELAYHOST_USER:-}" ]; then
    echo "${RELAYHOST} ${RELAYHOST_USER}:${RELAYHOST_PASSWORD:-}" > /etc/postfix/sasl_passwd
    chmod 600 /etc/postfix/sasl_passwd
    postmap lmdb:/etc/postfix/sasl_passwd
    postconf -e "smtp_sasl_auth_enable=yes" \
      "smtp_sasl_password_maps=lmdb:/etc/postfix/sasl_passwd" \
      "smtp_sasl_security_options=noanonymous"
  fi
else
  postconf -e "relayhost="
fi

newaliases 2>/dev/null || true
postfix check
echo "[postfix] relay for ${ALLOWED_RECIPIENT_DOMAINS} via ${RELAYHOST:-direct MX delivery}"
exec postfix start-fg
