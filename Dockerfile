FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o /vault .
# The image must carry the licenses of the libraries compiled into it
RUN mkdir -p /licenses/go && cp LICENSE.md /licenses/ && cp "$(go env GOROOT)/LICENSE" /licenses/go/ && \
    go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' . | sort -u | while read -r path version dir; do \
      mkdir -p "/licenses/$path" && cp "$dir"/LICENSE* "/licenses/$path/" && echo "Source: https://proxy.golang.org/$(echo "$path" | sed 's/[A-Z]/!\L&/g')/@v/$version.zip" > "/licenses/$path/SOURCE"; \
    done

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /vault /vault
COPY --from=build /licenses /licenses
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/vault"]
