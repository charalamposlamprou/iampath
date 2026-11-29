# IAMPath container image.
# The runtime is AWS's aws-cli image because kubeconfigs written by `aws eks update-kubeconfig`
# authenticate by running `aws eks get-token`; a minimal image without the CLI cannot reach EKS.

FROM golang:1.24.2-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
ARG VERSION=dev
ARG COMMIT=none
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/iampath/iampath/cmd/iampath/cli.Version=${VERSION} -X github.com/iampath/iampath/cmd/iampath/cli.Commit=${COMMIT}" \
      -o /out/iampath ./cmd/iampath

FROM public.ecr.aws/aws-cli/aws-cli:2.27.46
COPY --from=build /out/iampath /usr/local/bin/iampath
# Run as an unprivileged user; IAMPath only reads credentials, kubeconfigs, and snapshots.
RUN echo 'iampath:x:10001:10001::/home/iampath:/sbin/nologin' >> /etc/passwd \
    && echo 'iampath:x:10001:' >> /etc/group \
    && mkdir -p /home/iampath /work \
    && chown 10001:10001 /home/iampath /work
USER 10001:10001
ENV HOME=/home/iampath
WORKDIR /work
EXPOSE 8080
ENTRYPOINT ["iampath"]
CMD ["--help"]
