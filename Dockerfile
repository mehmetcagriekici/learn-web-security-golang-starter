FROM golang:1.27.0-alpine AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . /app
RUN CGO_ENABLED=0 go build -trimpath -o /app/bearly-secure ./cmd/server
RUN CGO_ENABLED=0 go build -trimpath -o /app/bearly-attacker-lab ./cmd/attackerlab

FROM alpine:3.22
WORKDIR /app
COPY --from=build /app/data/uploads/mystery-shack-tax-exemption.pdf /app/data/uploads/
COPY --from=build /app/attacker-lab/ /app/
COPY --from=build /app/web /app/
RUN apk add --no-cache ca-certificates && addgroup -S bearly && adduser -S -G bearly bearly && chown -R bearly:bearly /app/data
USER bearly
CMD ["./bearly-secure"]
