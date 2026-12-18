# Runtime-only image: kb is NOT built inside Docker. Compose mounts a host
# directory with the prebuilt binary (default ./bin) read-only at /app and runs
# /app/kb serve. Uses the locally available Alpine image to avoid registry pulls.
FROM alpine:3.25.0
RUN mkdir -p /data && touch /data/.keep && chown -R 65532:65532 /data
WORKDIR /app
EXPOSE 9025
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 CMD ["/app/kb", "healthcheck"]
USER 65532:65532
ENTRYPOINT ["/app/kb"]
CMD ["serve"]
