.PHONY: all lock image tarball load sbom trivyscan grypescan run tidy clean help

BAZEL ?= bazel
REGISTRY ?= ttl.sh
REPOSITORY ?= 88a687e2-bd93-4837-8550-02c4f52677ff/hello
TAG ?= 1h

all: image sbom

help:
	@echo "Targets:"
	@echo "  image     - build the OCI image layout (bazel-bin/image/)"
	@echo "  tarball   - build the Docker-format image tarball (bazel-bin/load/tarball.tar)"
	@echo "  load      - load the image into Docker"
	@echo "  run       - load and run the container"
	@echo "  sbom      - generate CycloneDX SBOM (bazel-bin/sbom.cdx.json)"
	@echo "  lock      - regenerate base/apko.lock.json from base/apko.yaml"
	@echo "  tidy      - go mod tidy + bazel mod tidy"
	@echo "  clean     - bazel clean"

lock:
	$(BAZEL) run //base:base.lock

image:
	$(BAZEL) build //:image
	@echo "OCI image layout: bazel-bin/image"

tarball:
	$(BAZEL) build //:load --output_groups=+tarball
	@echo "Docker tarball: bazel-bin/load/tarball.tar"

load:
	$(BAZEL) run //:load
	docker tag hello:latest $(REGISTRY)/$(REPOSITORY):$(TAG)

push: load
	docker push $(REGISTRY)/$(REPOSITORY):$(TAG)

run: load
	docker run --rm $(REGISTRY)/$(REPOSITORY):$(TAG)

bazel-bin/sbom.cdx.json:
	$(BAZEL) build //:sbom
	@echo "SBOM: bazel-bin/sbom.cdx.json"


bazel-bin/sbom.syft.json: bazel-bin/sbom.cdx.json
	syft convert bazel-bin/sbom.cdx.json --output syft-json=bazel-bin/sbom.syft.json

sbom: bazel-bin/sbom.cdx.json bazel-bin/sbom.syft.json

grypescan: sbom
	grype sbom:bazel-bin/sbom.syft.json

trivyscan: load
	trivy image $(REGISTRY)/$(REPOSITORY):$(TAG)

tidy:
	go mod tidy
	$(BAZEL) mod tidy

clean:
	$(BAZEL) clean
	docker rmi $(REGISTRY)/$(REPOSITORY):$(TAG) hello:latest
