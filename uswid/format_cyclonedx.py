#!/usr/bin/python3
# -*- coding: utf-8 -*-
#
# Copyright (C) 2021 Richard Hughes <richard@hughsie.com>
# (c) Copyright 2025 HP Development Company, L.P.
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
#
# pylint: disable=protected-access,too-many-locals

from typing import Dict, Any, Optional, List

import json
import uuid
from datetime import datetime, timezone

from uswid import __version__

from .container import uSwidContainer
from .format import uSwidFormatBase
from .component import uSwidComponent, uSwidComponentType
from .link import uSwidLink, uSwidLinkRel
from .payload import uSwidPayload
from .enums import uSwidVersionScheme
from .evidence import uSwidEvidence
from .entity import uSwidEntity, uSwidEntityRole
from .errors import NotSupportedError
from .hash import uSwidHash, uSwidHashAlg
from .patch import uSwidPatch, uSwidPatchType


def _convert_hash_alg_to_str(alg_id: uSwidHashAlg) -> str:
    return {
        uSwidHashAlg.SHA1: "SHA-1",
        uSwidHashAlg.SHA256: "SHA-256",
        uSwidHashAlg.SHA384: "SHA-384",
        uSwidHashAlg.SHA512: "SHA-512",
    }.get(alg_id, "UNKNOWN")


def _convert_str_to_hash_alg(alg_id: str) -> uSwidHashAlg:
    return {
        "SHA-1": uSwidHashAlg.SHA1,
        "SHA-256": uSwidHashAlg.SHA256,
        "SHA-384": uSwidHashAlg.SHA384,
        "SHA-512": uSwidHashAlg.SHA512,
    }.get(alg_id, uSwidHashAlg.UNKNOWN)


def _convert_str_to_version_scheme(version_scheme: str) -> uSwidVersionScheme:
    return {
        "multipartnumeric": uSwidVersionScheme.MULTIPARTNUMERIC,
        "multipartnumeric_suffix": uSwidVersionScheme.MULTIPARTNUMERIC_SUFFIX,
        "alphanumeric": uSwidVersionScheme.ALPHANUMERIC,
        "decimal": uSwidVersionScheme.DECIMAL,
        "semver": uSwidVersionScheme.SEMVER,
    }.get(version_scheme, uSwidVersionScheme.UNKNOWN)


def _convert_str_to_component_type(value: Optional[str]) -> uSwidComponentType:
    """Map a CycloneDX component type to the nearest SWID component type.

    CycloneDX 1.4+ defines component types (device-driver, framework,
    operating-system, container, platform, file, cryptographic-asset, ...) that
    have no native SWID/coSWID equivalent. Map each to the closest SWID type and
    fall back to FIRMWARE for anything unknown, so a valid CycloneDX SBOM never
    crashes the importer. (uSwidComponentType.from_str stays pure to the defined
    SWID types.)
    """
    alias = {
        "framework": "library",
        "device-driver": "firmware",
        "device": "firmware",
        "platform": "firmware",
        "operating-system": "application",
        "container": "application",
        "file": "library",
        "cryptographic-asset": "library",
        "machine-learning-model": "application",
        "data": "library",
    }
    key = (value or "firmware").lower()
    key = alias.get(key, key)
    try:
        return uSwidComponentType.from_str(key)
    except KeyError:
        return uSwidComponentType.FIRMWARE


def _convert_entity_to_dict(entity: uSwidEntity) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    if entity.name:
        data["name"] = entity.name
    if entity.regid:
        data["url"] = [entity.regid]
    return data


def _convert_entity_from_dict(data: Dict[str, Any]) -> uSwidEntity:
    if isinstance(data, list):
        raise NotSupportedError("multiple entities not expected")
    try:
        regid = data.get("url")
        if isinstance(regid, list):
            regid = regid[0]
    except IndexError:
        regid = None
    return uSwidEntity(name=data.get("name"), regid=regid)


# CycloneDX property names this class models as first-class attributes. They are
# owned by those attributes, never by the generic property dict, so that a
# round trip cannot move a value from one to the other.
_RESERVED_PROPERTY_NAMES = (
    "colloquialVersion",
    "revision",
    "product",
    "versionScheme",
)


class uSwidFormatCycloneDX(uSwidFormatBase):
    """CycloneDX file"""

    def __init__(self) -> None:
        """Initializes uSwidFormatCycloneDX"""
        uSwidFormatBase.__init__(self, "CycloneDX")
        self.serial_number: Optional[str] = None
        self.timestamp: Optional[str] = None

    def _load_patch(self, data: Dict[str, Any]) -> uSwidPatch:

        patch = uSwidPatch()
        try:
            patch.type = uSwidPatchType.from_str(data["type"])
        except KeyError:
            pass
        try:
            patch.url = str(data["diff"]["url"])
        except KeyError:
            pass
        try:
            patch.description = str(data["resolves"]["description"])
        except KeyError:
            pass
        try:
            for ref in data["resolves"]["references"]:
                patch.references.append(str(ref))
        except KeyError:
            pass
        return patch

    def _load_component_internal(
        self, component: uSwidComponent, data: Dict[str, Any]
    ) -> None:

        component.type = _convert_str_to_component_type(data.get("type"))
        component.persistent_id = data.get("group")
        component.cpe = data.get("cpe")
        component.software_name = data.get("name")
        component.software_version = data.get("version")
        component.summary = data.get("description")
        component.tag_id = data.get("bom-ref")

        if "swid" in data:
            if not component.tag_id:
                component.tag_id = data["swid"].get("tagId")
            if not component.software_name:
                component.software_name = data["swid"].get("name")
            if not component.software_version:
                component.software_version = data["swid"].get("version")
            component.tag_version = data["swid"].get("tagVersion") or 0
        if not component.tag_id:
            component.tag_id = str(uuid.uuid4())
        for eref_data in data.get("externalReferences", []):
            if eref_data["type"] == "vcs":
                component.add_link(
                    uSwidLink(rel=uSwidLinkRel.SEE_ALSO, href=eref_data["url"])
                )
                if "hashes" in eref_data:
                    try:
                        component.edition = eref_data["hashes"][0]["content"]
                    except KeyError:
                        pass

        for meta in data.get("properties", []):
            prop_name = meta.get("name")
            prop_value = meta.get("value")
            if prop_name == "colloquialVersion":
                component.colloquial_version = prop_value
            elif prop_name == "revision":
                component.revision = prop_value
            elif prop_name == "product":
                component.product = prop_value
            elif prop_name == "versionScheme":
                component.version_scheme = _convert_str_to_version_scheme(prop_value)
            elif prop_name and isinstance(prop_value, str):
                component.add_property(prop_name, prop_value)

        try:
            component.activation_status = data["pedigree"]["notes"]
        except KeyError:
            pass

        try:
            for component_child in data["pedigree"]["ancestors"]:
                ancestor = uSwidComponent()
                self._load_component_internal(ancestor, component_child)
                component.ancestors.append(ancestor)
        except KeyError:
            pass

        try:
            patches = data["pedigree"]["patches"]
            for patch in patches:
                component.add_patch(self._load_patch(patch))
        except KeyError:
            pass

        for hash_data in data.get("hashes", []):
            payload = uSwidPayload()
            payload.add_hash(
                uSwidHash(
                    alg_id=_convert_str_to_hash_alg(hash_data.get("alg")),
                    value=hash_data.get("content"),
                )
            )
            component.add_payload(payload)

        for lic in data.get("licenses", []):
            url: Optional[str] = None
            spdx_id: Optional[str] = None
            name: Optional[str] = None
            if isinstance(lic, str):
                spdx_id = lic
            else:
                url = lic["license"].get("url")
                spdx_id = lic["license"].get("id")
                name = lic["license"].get("name")
            if url:
                component.add_link(uSwidLink(rel=uSwidLinkRel.LICENSE, href=url))
            elif spdx_id:
                component.add_link(
                    uSwidLink(
                        rel=uSwidLinkRel.LICENSE,
                        spdx_id=spdx_id,
                    )
                )
            elif name:
                component.add_link(uSwidLink(rel=uSwidLinkRel.LICENSE, href=name))

        # entities
        if "supplier" in data:
            entity = _convert_entity_from_dict(data["supplier"])
            entity.roles = [uSwidEntityRole.SOFTWARE_CREATOR]
            component.add_entity(entity)
        if "publisher" in data:
            entity = _convert_entity_from_dict(data["publisher"])
            entity.roles = [uSwidEntityRole.DISTRIBUTOR]
            component.add_entity(entity)
        if "manufacturer" in data:
            entity = _convert_entity_from_dict(data["manufacturer"])
            entity.roles = [uSwidEntityRole.LICENSOR]
            component.add_entity(entity)
        for author_data in data.get("authors", []):
            entity = _convert_entity_from_dict(author_data)
            entity.roles = [uSwidEntityRole.MAINTAINER]
            component.add_entity(entity)

        # we only have authors
        entity_authors = component.get_entity_by_role(uSwidEntityRole.MAINTAINER)
        if entity_authors and not component.get_entity_by_role(
            uSwidEntityRole.SOFTWARE_CREATOR
        ):
            entity_authors.add_role(uSwidEntityRole.SOFTWARE_CREATOR)

    def load(self, blob: bytes, path: Optional[str] = None) -> uSwidContainer:
        try:
            root = json.loads(blob)
        except json.decoder.JSONDecodeError as e:
            raise NotSupportedError(f"invalid JSON: {e}") from e

        if root.get("bomFormat") != "CycloneDX":
            raise NotSupportedError("not in CycloneDX format")

        # tag creator
        tag_creators: List[str] = []
        metadata = root.get("metadata")
        if metadata:
            for data_author in metadata.get("authors", []):
                if data_author["name"] == "NOASSERTION":
                    continue
                tag_creators.append(data_author["name"])

        container = uSwidContainer()
        components_by_bom_ref: Dict[str, uSwidComponent] = {}

        # primary component may live in metadata
        if metadata and metadata.get("component"):
            component = uSwidComponent()
            self._load_component_internal(component, metadata["component"])
            if not component.tag_version:
                try:
                    component.tag_version = int(root["version"])
                except (KeyError, ValueError, TypeError):
                    pass
            if metadata["component"].get("bom-ref"):
                components_by_bom_ref[metadata["component"]["bom-ref"]] = component
            if component.tag_id and not container.get_by_id(component.tag_id):
                container.append(component)
                # the person that created the source file
                for tag_creator in tag_creators:
                    component.add_entity(
                        uSwidEntity(
                            name=tag_creator, roles=[uSwidEntityRole.TAG_CREATOR]
                        )
                    )

        for data in root.get("components", []):
            component = uSwidComponent()
            self._load_component_internal(component, data)
            if not component.tag_version:
                try:
                    component.tag_version = int(root["version"])
                except (KeyError, ValueError, TypeError):
                    pass
            component_existing = (
                container.get_by_id(component.tag_id) if component.tag_id else None
            )
            if data.get("bom-ref"):
                components_by_bom_ref[data["bom-ref"]] = component_existing or component
            if component_existing:
                continue
            container.append(component)

            # the person that created the source file
            for tag_creator in tag_creators:
                component.add_entity(
                    uSwidEntity(name=tag_creator, roles=[uSwidEntityRole.TAG_CREATOR])
                )

        for dep in root.get("dependencies", []):
            component_ref = container.get_by_id(dep["ref"])
            if not component_ref:
                continue

            # this is an array, but older versions of uSWID saved a string
            depends_on = dep.get("dependsOn", [])
            if isinstance(depends_on, str):
                depends_on = [depends_on]
            for depends_on_ref in depends_on:
                component_other = container.get_by_id(depends_on_ref)
                if not component_other:
                    continue
                if component_other.tag_id == "compiler":
                    component_ref.add_link(
                        uSwidLink(
                            rel=uSwidLinkRel.COMPILER,
                            href=component_other.software_name,
                        )
                    )
                else:
                    component_ref.add_link(
                        uSwidLink(
                            rel=uSwidLinkRel.COMPONENT, href=component_other.tag_id
                        )
                    )

        for ann in root.get("annotations", []):
            date: Optional[datetime] = None
            try:
                date = datetime.fromisoformat(ann["timestamp"])
            except (KeyError, ValueError, TypeError):
                pass
            for subject in ann.get("subjects", []):
                component_ref = components_by_bom_ref.get(
                    subject
                ) or container.get_by_id(subject)
                if not component_ref:
                    continue
                component_ref.add_evidence(
                    uSwidEvidence(date=date, device_id=ann.get("text") or None)
                )

        return container

    def save(self, container: uSwidContainer) -> bytes:
        # header
        root: Dict[str, Any] = {}
        root["bomFormat"] = "CycloneDX"
        root["specVersion"] = "1.6"
        root["serialNumber"] = self.serial_number or f"urn:uuid:{str(uuid.uuid4())}"

        # MAX() of all the component tag versions
        version: int = 1
        for component in container:
            version = max(version, component.tag_version)
        root["version"] = version

        # metadata
        metadata: Dict[str, Any] = {}
        metadata["timestamp"] = self.timestamp or datetime.now(timezone.utc).isoformat()
        root["metadata"] = metadata

        # find tag creator
        metadata_authors: List[str] = []
        for component in container:
            entity = component.get_entity_by_role(uSwidEntityRole.TAG_CREATOR)
            if not entity:
                continue
            if entity.name in metadata_authors:
                continue
            if entity.name in ["NOASSERTION"]:
                continue
            metadata_authors.append(entity.name)

        # generator
        metadata["tools"] = [
            {"vendor": "uSWID Authors", "name": "uSWID", "version": __version__}
        ]
        if metadata_authors:
            data_metadata_authors: List[Dict[str, str]] = []
            for name in metadata_authors:
                data_metadata_authors.append({"name": name})
            metadata["authors"] = data_metadata_authors

        # we are generating as part of the build?
        has_compiler = False
        for component in container:
            if component.get_link_by_rel(uSwidLinkRel.COMPILER):
                has_compiler = True
                break
        metadata["lifecycles"] = [{"phase": "build" if has_compiler else "pre-build"}]

        # find components
        components: List[Dict[str, Any]] = []
        dependencies: Dict[Optional[str], List[str]] = {}
        annotations: List[Dict[str, Any]] = []
        components_by_link_id = container.get_components_by_link_id()
        for component in container:
            # annotations need a reference to the component
            bom_ref = component.tag_id
            if not bom_ref and component.evidences:
                bom_ref = str(uuid.uuid4())
            components.append(self._save_component(component, bom_ref=bom_ref))
            for evidence in component.evidences:
                # the timestamp and text are both required
                annotations.append(
                    {
                        "subjects": [bom_ref],
                        "annotator": {
                            "component": {"type": "application", "name": "uSWID"}
                        },
                        "timestamp": (
                            evidence.date.isoformat()
                            if evidence.date
                            else metadata["timestamp"]
                        ),
                        "text": evidence.device_id or "",
                    }
                )
            for link in component.links:
                if link.rel in [uSwidLinkRel.COMPILER]:
                    components.append(
                        self._save_component(
                            uSwidComponent(tag_id="compiler", software_name=link.href)
                        )
                    )
                    dependencies.setdefault(component.tag_id, []).append("compiler")
                if link.rel in [uSwidLinkRel.COMPONENT] and link.href:
                    # use the same ID as the bom-ref of the target component
                    link_id = link.href
                    if link_id.startswith("swid:"):
                        link_id = link_id[5:]
                    component_tgt = link.component or components_by_link_id.get(link_id)
                    if component_tgt and component_tgt.tag_id:
                        depends_on = component_tgt.tag_id
                    else:
                        depends_on = link_id
                    dependencies.setdefault(component.tag_id, []).append(depends_on)

        # optional
        if components:
            root["components"] = components
        if dependencies:
            root["dependencies"] = [
                {"ref": ref, "dependsOn": depends_on}
                for ref, depends_on in dependencies.items()
            ]
        if annotations:
            root["annotations"] = annotations

        return json.dumps(root, indent=2, ensure_ascii=False).encode()

    def _save_patch(self, patch: uSwidPatch) -> Dict[str, Any]:

        data: Dict[str, Any] = {}
        if patch.type:
            data["type"] = str(patch.type)
        if patch.url:
            data["diff"] = {"url": patch.url}
        if patch.description or patch.references:
            resolves: Dict[str, Any] = {}
            if patch.description:
                resolves["description"] = patch.description
            if patch.references:
                resolves["references"] = patch.references
            data["resolves"] = resolves
        return data

    def _save_component(
        self, component: uSwidComponent, bom_ref: Optional[str] = None
    ) -> Dict[str, Any]:
        root: Dict[str, Any] = {}
        root["type"] = str(component.type or uSwidComponentType.FIRMWARE)
        if component.persistent_id:
            root["group"] = component.persistent_id
        if component.cpe:
            root["cpe"] = component.cpe
        if component.software_name:
            root["name"] = component.software_name
        if component.software_version:
            root["version"] = component.software_version
        if component.summary:
            root["description"] = component.summary
        if bom_ref or component.tag_id:
            root["bom-ref"] = bom_ref or component.tag_id

        swid: Dict[str, Any] = {}
        if component.tag_version and component.tag_version > 1:
            if component.tag_id:
                swid["tagId"] = component.tag_id
            if component.software_name:
                swid["name"] = component.software_name
            if component.software_version:
                swid["version"] = component.software_version
            swid["tagVersion"] = component.tag_version
        if swid:
            root["swid"] = swid

        # save the source code VCS and colloquial version
        link_vcs = component.get_link_by_rel(uSwidLinkRel.SEE_ALSO)
        if link_vcs or component.edition:
            vcs_data: Dict[str, Any] = {"type": "vcs"}

            if link_vcs and link_vcs.href:
                vcs_data["url"] = link_vcs.href
            else:
                vcs_data["url"] = "https://NOASSERTION/"

            # set the correct hash algorithm automatically
            if component.edition:
                hash_tmp = uSwidHash(value=component.edition)
                vcs_data_hash = {"content": hash_tmp.value}
                if hash_tmp.alg_id:
                    vcs_data_hash["alg"] = _convert_hash_alg_to_str(hash_tmp.alg_id)
                vcs_data["hashes"] = [vcs_data_hash]
            root["externalReferences"] = [vcs_data]

        # additional metadata, not yet standardized in cdx
        metadata: Dict[str, str] = {}
        if component.colloquial_version:
            metadata["colloquialVersion"] = component.colloquial_version
        if component.product:
            metadata["product"] = component.product
        if component.revision:
            metadata["revision"] = component.revision
        if component.version_scheme:
            metadata["versionScheme"] = str(component.version_scheme)
        # generic properties, i.e. anything this class does not model itself
        for name, value in component.properties.items():
            if name not in _RESERVED_PROPERTY_NAMES:
                metadata[name] = value

        # pedigree
        pedigree: Dict[str, Any] = {}
        if component.activation_status:
            pedigree["notes"] = component.activation_status
        if component.ancestors:
            ancestors_data = []
            for ancestor in component.ancestors:
                ancestors_data.append(self._save_component(ancestor))
            pedigree["ancestors"] = ancestors_data
        if component.patches:
            patches_data = []
            for patch in component.patches:
                patches_data.append(self._save_patch(patch))
            pedigree["patches"] = patches_data
        if pedigree:
            root["pedigree"] = pedigree

        licenses: List[Dict[str, Any]] = []
        for link in component.links:
            if not link.href:
                continue
            if link.rel == uSwidLinkRel.LICENSE:
                license_choice: Dict[str, Any] = {}
                if link.spdx_id:
                    license_choice["license"] = {"url": link.href, "id": link.spdx_id}
                else:
                    license_choice["license"] = {"name": link.href}
                licenses.append(license_choice)
        if licenses:
            root["licenses"] = licenses

        # supplier and authors
        supplier: Optional[Dict[str, Any]] = None
        publisher: Optional[Dict[str, Any]] = None
        authors: List[Dict[str, Any]] = []
        manufacturer: Optional[Dict[str, Any]] = None
        for entity in component.entities:
            if uSwidEntityRole.LICENSOR in entity.roles:
                manufacturer = _convert_entity_to_dict(entity)
            if uSwidEntityRole.DISTRIBUTOR in entity.roles:
                publisher = _convert_entity_to_dict(entity)
            if uSwidEntityRole.SOFTWARE_CREATOR in entity.roles:
                supplier = _convert_entity_to_dict(entity)
            if uSwidEntityRole.MAINTAINER in entity.roles:
                authors.append(_convert_entity_to_dict(entity))
        if supplier:
            # the organization that supplied the component --
            # may often be the manufacturer, but may also be a distributor or repackager
            root["supplier"] = supplier
        if publisher:
            # the person(s) or organization(s) that published the component
            root["publisher"] = publisher
        if authors:
            # the person(s) who created the component --
            # authors are common in components created through manual processes
            root["authors"] = authors
        if manufacturer:
            # the organization that created the component --
            # manufacturer is common in components created through automated processes
            root["manufacturer"] = manufacturer
        hashes: List[Any] = []
        for payload in component.payloads:
            for ihash in payload.hashes:
                if not ihash.alg_id:
                    continue
                hashes.append(
                    {
                        "alg": _convert_hash_alg_to_str(ihash.alg_id),
                        "content": ihash.value,
                    }
                )
        if hashes:
            root["hashes"] = hashes

        # properties
        if metadata:
            properties: List[Dict[str, str]] = []
            for name, value in metadata.items():
                properties.append({"name": name, "value": value})
            root["properties"] = properties

        return root
