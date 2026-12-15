_APPLICATION_NAME := diraq
_APPLICATION_DESCRIPTION := Cryptographic asset scanner producing CycloneDX CBOMs
_APPLICATION_COPYRIGHT := 2026 © Andrea Funtò
_APPLICATION_LICENSE := Apache-2.0
_APPLICATION_LICENSE_URL := https://opensource.org/license/apache-2-0
_APPLICATION_MAINTAINER=dihedron.dev@gmail.com
_APPLICATION_VENDOR=dihedron.dev@gmail.com
_APPLICATION_PRODUCER_URL=https://github.com/dihedron/
_APPLICATION_DOWNLOAD_URL=$(_APPLICATION_PRODUCER_URL)$(_APPLICATION_NAME)
_APPLICATION_METADATA_PACKAGE=$$(grep "module .*" go.mod | sed 's/module //gi')/pkg/metadata

include help.mk
include go.mk
include release.mk
-include custom.mk
