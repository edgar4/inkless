FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/inkless ./cmd/inkless && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/inkless /inkless
COPY --from=build --chown=65532:65532 /out/data /data
WORKDIR /data
VOLUME /data
ENTRYPOINT ["/inkless"]
CMD ["serve"]
