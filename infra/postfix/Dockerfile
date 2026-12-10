FROM alpine:3.21
RUN apk add --no-cache postfix ca-certificates cyrus-sasl cyrus-sasl-login tzdata
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 25
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD postfix status >/dev/null 2>&1 || exit 1
ENTRYPOINT ["/entrypoint.sh"]
