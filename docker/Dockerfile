# The build context contains the extracted, tested Linux musl binary.
FROM alpine:3.23
RUN addgroup -S -g 10001 kittengrid && adduser -S -u 10001 -G kittengrid kittengrid
COPY --chmod=0755 kittengrid /usr/local/bin/kittengrid
USER kittengrid
WORKDIR /home/kittengrid
ENTRYPOINT ["/usr/local/bin/kittengrid"]
CMD ["--help"]
