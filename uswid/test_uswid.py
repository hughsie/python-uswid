#!/usr/bin/python3
# -*- coding: utf-8 -*-
#
# Copyright (C) 2021 Richard Hughes <richard@hughsie.com>
# (c) Copyright 2026 HP Development Company, L.P.
#
# SPDX-License-Identifier: BSD-2-Clause-Patent
#
# pylint: disable=wrong-import-position,protected-access,too-many-lines

import os
import sys
import unittest
import datetime
from typing import Optional, Any
import shutil
import tempfile
import subprocess
import json
import io
import contextlib
import lzma
import struct

from lxml import etree as ET

# allows us to run this from the project root
sys.path.append(os.path.realpath("."))

from . import __version__ as tool_version
from .container import uSwidContainer
from .errors import NotSupportedError
from .link import uSwidLink, uSwidLinkRel
from .entity import uSwidEntity, uSwidEntityRole
from .enums import (
    USWID_HEADER_MAGIC,
    uSwidVersionScheme,
    uSwidPayloadCompression,
    uSwidPayloadFormat,
)
from .component import uSwidComponent, uSwidComponentType, _fix_appstream_id
from .hash import uSwidHash, uSwidHashAlg
from .payload import uSwidPayload
from .evidence import uSwidEvidence
from .patch import uSwidPatch, uSwidPatchType

from .format_ini import uSwidFormatIni
from .format_coswid import uSwidFormatCoswid, uSwidGlobalMap
from .format_swid import uSwidFormatSwid
from .format_cyclonedx import uSwidFormatCycloneDX, _convert_str_to_component_type
from .format_spdx import (
    uSwidFormatSpdx,
    _get_graph_nodes_by_type,
    _detect_spdx_json_version,
    _convert_hash_alg_id,
)
from .format_inf import uSwidFormatInf
from .format_uswid import uSwidFormatUswid
from .problem import uSwidProblem
from .container_utils import container_roundtrip
from .format_goswid import uSwidFormatGoswid
from .format_pkgconfig import uSwidFormatPkgconfig
from .vcs import uSwidVcs

from .purl import uSwidPurl

unittest.TestCase.maxDiff = None


class TestSwidEntity(unittest.TestCase):
    """Testcases for components, entities, links, evidence and payloads"""

    def setUp(self):
        self.git_path = "/tmp/uswid-test-git-tree"
        try:
            shutil.rmtree(self.git_path)
        except FileNotFoundError:
            pass

    def tearDown(self):
        try:
            shutil.rmtree(self.git_path)
        except FileNotFoundError:
            pass

    def _build_fake_git_path(self):
        subprocess.run(
            ["git", "init", self.git_path, "--initial-branch", "main"],
            cwd=".",
            check=True,
        )
        subprocess.run(
            ["git", "config", "user.email", "admin@example.com"],
            cwd=self.git_path,
            check=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "RH"],
            cwd=self.git_path,
            check=True,
        )
        subprocess.run(
            ["mkdir", "contrib"],
            cwd=self.git_path,
            check=True,
        )
        with open(os.path.join(self.git_path, "contrib", "bom.cdx.json"), "wb") as f:
            f.write(b"hello")
        subprocess.run(
            ["git", "add", "contrib/bom.cdx.json"],
            cwd=self.git_path,
            check=True,
        )
        subprocess.run(
            ["git", "commit", "-a", "-m", "Add SBOM"],
            cwd=self.git_path,
            check=True,
            env={},
        )
        subprocess.run(
            ["mkdir", "edk2"],
            cwd=self.git_path,
            check=True,
        )
        try:
            for basename in ["Shell.inf", "Shell.c", "Shell.h"]:
                shutil.copy(
                    os.path.join(".", "tests", "edk2", basename),
                    os.path.join(self.git_path, "edk2", basename),
                )
            subprocess.run(
                ["git", "add", "edk2/Shell.inf"],
                cwd=self.git_path,
                check=True,
            )
            subprocess.run(
                ["git", "commit", "-a", "-m", "Add EDK Inf"],
                cwd=self.git_path,
                check=True,
                env={},
            )
        except FileNotFoundError:
            pass
        subprocess.run(
            ["git", "tag", "v1.2.3"],
            cwd=self.git_path,
            check=True,
        )
        with open(os.path.join(self.git_path, "contrib", "bom.cdx.json"), "wb") as f:
            f.write(b"hello world")
        subprocess.run(
            ["git", "commit", "-a", "-m", "A SBOM fixup"],
            cwd=self.git_path,
            check=True,
            env={},
        )
        subprocess.run(
            [
                "git",
                "remote",
                "add",
                "origin",
                "git@github.com:hughsie/python-uswid.git",
            ],
            cwd=self.git_path,
            check=True,
        )

    def test_format_inf(self):
        """Unit tests for uSwidFormatInf"""

        # generate something plausible
        self._build_fake_git_path()

        fmt_parent = uSwidFormatCycloneDX()
        try:
            with open("./tests/edk2/sbom.cdx.json", "rb") as f:
                container_parent = fmt_parent.load(f.read())
        except FileNotFoundError:
            return
        print(container_parent)

        fmt = uSwidFormatInf()
        fn = os.path.join(self.git_path, "edk2", "Shell.inf")
        try:
            with open(fn, "rb") as f:
                container = fmt.load(f.read(), path=fn)
        except FileNotFoundError:
            return
        for component in container:
            fmt.incorporate(container_parent, component)
            container_parent.append(component)

        self.assertIsNotNone(
            container_parent.get_by_id("pkg:github/tianocore/edk2@202411")
        )
        self.assertIsNotNone(
            container_parent.get_by_id("pkg:github/tianocore/edk2@202411#Shell")
        )

        fmt_parent.serial_number = "urn:uuid:00000000-0000-0000-0000-000000000000"
        fmt_parent.timestamp = "2024-01-01T00:00:00.000000+00:00"
        self.assertEqual(
            fmt_parent.save(container_parent).decode(),
            """{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000",
  "version": 1,
  "metadata": {
    "timestamp": "2024-01-01T00:00:00.000000+00:00",
    "tools": [
      {
        "vendor": "uSWID Authors",
        "name": "uSWID",
        "version": "@USWID_VERSION@"
      }
    ],
    "authors": [
      {
        "name": "RH"
      }
    ],
    "lifecycles": [
      {
        "phase": "pre-build"
      }
    ]
  },
  "components": [
    {
      "type": "firmware",
      "cpe": "cpe:2.3:a:tianocore:edk2:202411:*:*:*:*:*:*:*",
      "name": "EDK II",
      "version": "edk2-stable202411-105-gd55d4e22f4",
      "description": "A cross-platform firmware development environment for UEFI and PI specifications",
      "bom-ref": "pkg:github/tianocore/edk2@202411",
      "externalReferences": [
        {
          "type": "vcs",
          "url": "https://github.com/tianocore/edk2"
        }
      ],
      "licenses": [
        {
          "license": {
            "url": "https://spdx.org/licenses/BSD-2-Clause.html",
            "id": "BSD-2-Clause"
          }
        }
      ],
      "supplier": {
        "name": "EDK II developers"
      },
      "authors": [
        {
          "name": "EDK II authors"
        }
      ]
    },
    {
      "type": "application",
      "group": "7c04a583-9e3e-4f1c-ad65-e05268d0b4d1",
      "cpe": "cpe:2.3:a:tianocore:edk2:202411:*:*:*:*:*:*:Shell",
      "name": "Shell",
      "version": "1.0",
      "description": "This is the shell application",
      "bom-ref": "pkg:github/tianocore/edk2@202411#Shell",
      "externalReferences": [
        {
          "type": "vcs",
          "url": "https://github.com/tianocore/edk2"
        }
      ],
      "licenses": [
        {
          "license": {
            "url": "https://spdx.org/licenses/BSD-2-Clause-Patent.html",
            "id": "BSD-2-Clause-Patent"
          }
        }
      ],
      "supplier": {
        "name": "EDK II developers"
      },
      "authors": [
        {
          "name": "RH"
        }
      ],
      "properties": [
        {
          "name": "colloquialVersion",
          "value": "6e434ee13d3fe6f205f93523c7874a666a75aa6e443f6848a1c11af062861359"
        }
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "pkg:github/tianocore/edk2@202411",
      "dependsOn": [
        "pkg:github/tianocore/edk2@202411#Shell"
      ]
    },
    {
      "ref": "pkg:github/tianocore/edk2@202411#Shell",
      "dependsOn": [
        "pkg:github/tianocore/edk2@202411#BaseLib"
      ]
    }
  ]
}""".replace(
                "@USWID_VERSION@", tool_version
            ),
        )

    def test_vcs_verfmt(self):
        """Unit tests for uSwidVcs, version format conversion"""

        self.assertEqual(
            uSwidVersionScheme.from_version("123"), uSwidVersionScheme.DECIMAL
        )
        self.assertEqual(
            uSwidVersionScheme.from_version("1.2.3"), uSwidVersionScheme.SEMVER
        )
        self.assertEqual(
            uSwidVersionScheme.from_version("1.2.3-4"),
            uSwidVersionScheme.MULTIPARTNUMERIC,
        )
        self.assertEqual(
            uSwidVersionScheme.from_version("1.2.3-4~5"),
            uSwidVersionScheme.ALPHANUMERIC,
        )

    def test_component_type_from_str(self):
        """SWID stringifier stays pure; CycloneDX type mapping lives in the loader"""

        # uSwidComponentType.from_str: only the defined SWID types
        self.assertEqual(
            uSwidComponentType.from_str("firmware"), uSwidComponentType.FIRMWARE
        )
        self.assertEqual(
            uSwidComponentType.from_str("application"), uSwidComponentType.APPLICATION
        )
        self.assertEqual(
            uSwidComponentType.from_str("library"), uSwidComponentType.LIBRARY
        )

        # CycloneDX 1.4+ types are mapped to the nearest SWID type in the
        # CycloneDX loader, and never crash the importer
        self.assertEqual(
            _convert_str_to_component_type("device-driver"), uSwidComponentType.FIRMWARE
        )
        self.assertEqual(
            _convert_str_to_component_type("framework"), uSwidComponentType.LIBRARY
        )
        self.assertEqual(
            _convert_str_to_component_type("operating-system"),
            uSwidComponentType.APPLICATION,
        )
        self.assertEqual(
            _convert_str_to_component_type("cryptographic-asset"),
            uSwidComponentType.LIBRARY,
        )
        # native SWID types still resolve through the loader
        self.assertEqual(
            _convert_str_to_component_type("firmware"), uSwidComponentType.FIRMWARE
        )
        # matching is case-insensitive
        self.assertEqual(
            _convert_str_to_component_type("Device-Driver"), uSwidComponentType.FIRMWARE
        )
        # empty / unknown values fall back to FIRMWARE instead of raising
        self.assertEqual(
            _convert_str_to_component_type(""), uSwidComponentType.FIRMWARE
        )
        self.assertEqual(
            _convert_str_to_component_type("totally-unknown"),
            uSwidComponentType.FIRMWARE,
        )

    def test_container(self):
        """Unit tests for uSwidContainer"""

        container = uSwidContainer()

        self.assertIsNone(container.get_by_id("pkg:github/tianocore/edk2@202411"))

        # exact match
        container.append(uSwidComponent(tag_id="pkg:github/tianocore/edk2@202411"))
        self.assertIsNotNone(container.get_by_id("pkg:github/tianocore/edk2@202411"))
        self.assertIsNone(container.get_by_id("pkg:github/tianocore/edk2"))

        # incomplete PURL match
        self.assertIsNone(
            container.get_by_id("pkg:github/tianocore/something@202411", fuzzy=True)
        )
        self.assertIsNone(
            container.get_by_id("pkg:github/tianocore/edk2@12345678", fuzzy=True)
        )
        self.assertIsNone(
            container.get_by_id("pkg:github/intel/edk2@202411", fuzzy=True)
        )
        self.assertIsNotNone(
            container.get_by_id("pkg:github/tianocore/edk2", fuzzy=True)
        )
        self.assertIsNotNone(container.get_by_id("pkg:edk2", fuzzy=True))

    def test_vcs(self):
        """Unit tests for uSwidVcs"""

        # generate something plausible
        self._build_fake_git_path()

        vcs = uSwidVcs(filepath=os.path.join(self.git_path, "contrib", "bom.cdx.json"))

        # 0.5.0
        self.assertEqual(vcs.get_tag(), "1.2.3")

        # 0.5.0-25-g26af980
        self.assertEqual(vcs.get_version().rsplit("-", maxsplit=1)[0], "v1.2.3-1")

        # main
        self.assertEqual(vcs.get_branch(), "main")

        # 26af9806ef407b171481ff234d2fe16386dc75eb
        self.assertEqual(len(vcs.get_commit()), 40)

        # /home/hughsie/Code/uswid
        value: Optional[str] = vcs.get_toplevel()
        self.assertEqual(value, self.git_path)

        # https://github.com/hughsie/python-uswid
        value = vcs.get_remote_url()
        self.assertEqual(value, "https://github.com/hughsie/python-uswid")

        # me!
        self.assertEqual(vcs.get_sbom_authors(), ["RH"])
        self.assertEqual(vcs.get_authors(), ["RH"])

    def test_entity(self):
        """Unit tests for uSwidEntity"""
        entity = uSwidEntity(
            name="test", regid="example.com", roles=[uSwidEntityRole.MAINTAINER]
        )
        self.assertEqual(
            str(entity),
            'uSwidEntity(regid="example.com",name="test",roles=[MAINTAINER])',
        )
        self.assertEqual(
            str(uSwidFormatCoswid()._save_entity(entity)),  # type: ignore
            "{<uSwidGlobalMap.ENTITY_NAME: 31>: 'test', "
            + "<uSwidGlobalMap.REG_ID: 32>: 'example.com', "
            + "<uSwidGlobalMap.ROLE: 33>: <uSwidEntityRole.MAINTAINER: 6>}",
        )

        entity.roles.append(uSwidEntityRole.SOFTWARE_CREATOR)
        self.assertEqual(
            str(uSwidFormatCoswid()._save_entity(entity)),  # type: ignore
            "{<uSwidGlobalMap.ENTITY_NAME: 31>: 'test', "
            + "<uSwidGlobalMap.REG_ID: 32>: 'example.com', "
            + "<uSwidGlobalMap.ROLE: 33>: [<uSwidEntityRole.MAINTAINER: 6>, "
            + "<uSwidEntityRole.SOFTWARE_CREATOR: 2>]}",
        )

        # SWID XML import
        entity = uSwidEntity()
        uSwidFormatSwid()._load_entity(  # type: ignore
            entity,
            ET.Element(
                "Entity",
                attrib={"name": "foo", "regid": "bar", "role": "tagCreator maintainer"},
            ),
        )
        self.assertEqual(
            str(entity),
            'uSwidEntity(regid="bar",name="foo",roles=[TAG_CREATOR,MAINTAINER])',
        )
        with self.assertRaises(NotSupportedError):
            uSwidFormatSwid()._load_entity(  # type: ignore
                entity,
                ET.Element(
                    "Entity", attrib={"name": "foo", "regid": "bar", "role": "baz"}
                ),
            )

        # INI import
        entity = uSwidEntity()
        uSwidFormatIni()._load_entity(  # type: ignore
            entity,
            {"name": "foo", "regid": "bar", "extra-roles": "TagCreator,Maintainer"},
            role_hint="Distributor",
        )
        self.assertEqual(
            str(entity),
            'uSwidEntity(regid="bar",name="foo",roles=[TAG_CREATOR,MAINTAINER])',
        )
        with self.assertRaises(NotSupportedError):
            uSwidFormatIni()._load_entity(  # type: ignore
                entity, {"name": "foo", "regid": "bar", "extra-roles": "baz"}
            )

        # SWID XML export
        root = ET.Element("SoftwareIdentity")
        uSwidFormatSwid()._save_entity(entity, root)  # type: ignore
        self.assertEqual(
            ET.tostring(root, encoding="utf-8"),
            b"<SoftwareIdentity>"
            b'<Entity name="foo" regid="bar" role="tagCreator maintainer"/>'
            b"</SoftwareIdentity>",
        )

    def test_link(self):
        """Unit tests for uSwidLink"""
        # enumerated type
        link = uSwidLink(href="http://test.com/", rel=uSwidLinkRel.SEE_ALSO)
        self.assertEqual(str(link), 'uSwidLink(rel="see-also",href="http://test.com/")')
        self.assertEqual(
            str(uSwidFormatCoswid()._save_link(link)),  # type: ignore
            "{<uSwidGlobalMap.HREF: 38>: 'http://test.com/', "
            + "<uSwidGlobalMap.REL: 40>: <uSwidLinkRel.SEE_ALSO: 9>}",
        )

        # rel from IANA "Software Tag Link Relationship Values" registry
        link = uSwidLink(href="http://test.com/", rel=uSwidLinkRel.LICENSE)
        self.assertEqual(str(link), 'uSwidLink(rel="license",href="http://test.com/")')
        self.assertEqual(
            str(uSwidFormatCoswid()._save_link(link)),  # type: ignore
            "{<uSwidGlobalMap.HREF: 38>: 'http://test.com/', "
            + "<uSwidGlobalMap.REL: 40>: <uSwidLinkRel.LICENSE: -2>}",
        )

        # SWID XML import
        link = uSwidLink()
        uSwidFormatSwid()._load_link(  # type: ignore
            link,
            ET.Element(
                "Url",
                attrib={"href": "http://test.com/", "rel": "seeAlso"},
            ),
        )
        self.assertEqual(str(link), 'uSwidLink(rel="see-also",href="http://test.com/")')

        # INI import
        link = uSwidLink()
        uSwidFormatIni()._load_link(  # type: ignore
            link,
            {"href": "http://test.com/", "rel": "see-also"},
        )
        self.assertEqual(str(link), 'uSwidLink(rel="see-also",href="http://test.com/")')

        # SWID XML export
        root = ET.Element("SoftwareIdentity")
        uSwidFormatSwid()._save_link(link, root)  # type: ignore
        self.assertEqual(
            ET.tostring(root, encoding="utf-8"),
            b"<SoftwareIdentity>"
            b'<Link href="http://test.com/" rel="see-also"/>'
            b"</SoftwareIdentity>",
        )

    def test_payload(self):
        """Unit tests for uSwidPayload"""
        self.maxDiff = None

        # enumerated type
        payload = uSwidPayload(name="foo", size=123)
        payload.add_hash(
            uSwidHash(
                alg_id=uSwidHashAlg.SHA256,
                value="067cb8292dc062eabbe05734ef7987eb1333b6b6",
            )
        )
        self.assertEqual(
            str(payload),
            'uSwidPayload(name="foo",size=123)\n'
            ' - uSwidHash(alg_id=SHA256,value="067cb8292dc062eabbe05734ef7987eb1333b6b6")',
        )
        payload.remove_hash(uSwidHashAlg.SHA256)
        self.assertEqual(
            str(uSwidFormatCoswid()._save_payload(payload)),  # type: ignore
            "{<uSwidGlobalMap.FILE: 17>: {<uSwidGlobalMap.FS_NAME: 24>: 'foo', <uSwidGlobalMap.SIZE: 20>: 123}}",
        )

        # SWID XML import
        payload = uSwidPayload()
        uSwidFormatSwid()._load_payload(  # type: ignore
            payload,
            ET.Element(
                "File",
                attrib={
                    "name": "foo",
                    "size": "123",
                    "{http://www.w3.org/2001/04/xmlenc#sha256}hash": "067cb8292dc062eabbe05734ef7987eb1333b6b6",
                },
            ),
        )
        self.assertEqual(
            str(payload),
            'uSwidPayload(name="foo",size=123)\n'
            ' - uSwidHash(alg_id=SHA256,value="067cb8292dc062eabbe05734ef7987eb1333b6b6")',
        )

        # INI import
        payload = uSwidPayload()
        uSwidFormatIni()._load_payload(  # type: ignore
            payload,
            {
                "name": "foo",
                "size": "123",
                "hash": "8cab6b2125c2b561351b4e02ee531f26dde05c3c6a2be8ff942975fbdef6823c",
            },
        )
        self.assertEqual(
            str(payload),
            'uSwidPayload(name="foo",size=123)\n'
            ' - uSwidHash(alg_id=SHA256,value="8cab6b2125c2b561351b4e02ee531f26dde05c3c6a2be8ff942975fbdef6823c")',
        )

        # SWID XML export
        root = ET.Element("SoftwareIdentity")
        uSwidFormatSwid()._save_payload(payload, root)  # type: ignore
        self.assertEqual(
            ET.tostring(root, encoding="utf-8"),
            b"<SoftwareIdentity>"
            b'<File xmlns:SHA256="http://www.w3.org/2001/04/xmlenc#sha256" '
            b'xmlns:SHA512="http://www.w3.org/2001/04/xmlenc#sha512" name="foo" size="123" '
            b'SHA256:hash="8cab6b2125c2b561351b4e02ee531f26dde05c3c6a2be8ff942975fbdef6823c"/>'
            b"</SoftwareIdentity>",
        )

    def test_patch(self):
        """Unit tests for uSwidPatch"""
        self.maxDiff = None

        # enumerated type
        patch = uSwidPatch(
            type=uSwidPatchType.BACKPORT,
            url="http://foo",
            description="foo",
            references=["foo", "bar", "baz"],
        )
        self.assertEqual(
            str(patch),
            'uSwidPatch(type="backport", description="foo")',
        )

        # CycloneDX export
        jsonstr: str = json.dumps(uSwidFormatCycloneDX()._save_patch(patch))  # type: ignore
        self.assertEqual(
            jsonstr,
            '{"type": "backport", '
            '"diff": {"url": "http://foo"}, '
            '"resolves": {"description": "foo", "references": ["foo", "bar", "baz"]}}',
        )

        # CycloneDX import
        patch2 = uSwidFormatCycloneDX()._load_patch(json.loads(jsonstr))
        self.assertEqual(patch.type, patch2.type)
        self.assertEqual(patch.url, patch2.url)
        self.assertEqual(patch.description, patch2.description)
        self.assertEqual(patch.references, patch2.references)

        # INI export
        ini_save_patch = uSwidFormatIni()._save_patch(patch)
        self.assertEqual(
            ini_save_patch,
            {
                "type": "backport",
                "url": "http://foo",
                "description": "foo",
                "references": "foo,bar,baz",
            },
        )

        # INI import
        ini_load_patch = uSwidPatch()
        uSwidFormatIni()._load_patch(ini_load_patch, ini_save_patch)
        self.assertEqual(ini_load_patch.type, patch.type)
        self.assertEqual(ini_load_patch.url, patch.url)
        self.assertEqual(ini_load_patch.description, patch.description)
        self.assertEqual(ini_load_patch.references, patch.references)

    def test_evidence(self):
        """Unit tests for uSwidEvidence, including the optional measured hash"""
        self.maxDiff = None

        # an evidence entry can now carry a measured hash (RFC 9393 records the
        # measured hash on the evidence branch, inside a file-entry)
        evidence = uSwidEvidence(
            date=datetime.datetime.fromtimestamp(1600000000, tz=datetime.timezone.utc),
            device_id="localhost",
        )
        evidence.add_hash(
            uSwidHash(
                alg_id=uSwidHashAlg.SHA256,
                value="8cab6b2125c2b561351b4e02ee531f26dde05c3c6a2be8ff942975fbdef6823c",
            )
        )
        self.assertIn("SHA256", str(evidence))
        self.assertIn("8cab6b21", str(evidence))

        # CoSWID export nests the measured hash under a FILE entry — RFC 9393 puts a
        # hash-entry inside a file-entry, NOT at the evidence-map top level.
        data = uSwidFormatCoswid()._save_evidence(evidence)  # type: ignore
        self.assertNotIn(uSwidGlobalMap.HASH, data)  # not a bare hash at the map top
        self.assertIn(uSwidGlobalMap.FILE, data)
        self.assertIn(uSwidGlobalMap.HASH, data[uSwidGlobalMap.FILE])

        # full CBOR save() -> load() round-trip on a real component, with TWO distinct
        # algorithms, proves cross-tool interop (not just the in-memory helpers).
        component = uSwidComponent(tag_id="test", software_version="1.2.3")
        component.add_entity(
            uSwidEntity(name="test", roles=[uSwidEntityRole.TAG_CREATOR])
        )
        ev = uSwidEvidence(
            date=datetime.datetime.fromtimestamp(1600000000, tz=datetime.timezone.utc),
            device_id="localhost",
        )
        ev.add_hash(
            uSwidHash(
                alg_id=uSwidHashAlg.SHA256,
                value="8cab6b2125c2b561351b4e02ee531f26dde05c3c6a2be8ff942975fbdef6823c",
            )
        )
        ev.add_hash(uSwidHash(alg_id=uSwidHashAlg.SHA384, value="a" * 96))
        component.add_evidence(ev)
        blob = uSwidFormatCoswid().save(uSwidContainer([component]))
        component2 = uSwidFormatCoswid().load(blob)[0]
        self.assertEqual(len(component2.evidences), 1)
        got = {h.alg_id: h.value for h in component2.evidences[0].hashes}
        self.assertEqual(
            got[uSwidHashAlg.SHA256],
            "8cab6b2125c2b561351b4e02ee531f26dde05c3c6a2be8ff942975fbdef6823c",
        )
        self.assertEqual(got[uSwidHashAlg.SHA384], "a" * 96)

        # a second hash with the same algorithm is deduplicated by algorithm ID
        ev.add_hash(
            uSwidHash(
                alg_id=uSwidHashAlg.SHA256,
                value="067cb8292dc062eabbe05734ef7987eb1333b6b6067cb8292dc062eabbe05734",
            )
        )
        self.assertEqual(len(ev.hashes), 2)  # SHA256 (replaced) + SHA384
        replaced = {h.alg_id: h.value for h in ev.hashes}
        self.assertEqual(
            replaced[uSwidHashAlg.SHA256],
            "067cb8292dc062eabbe05734ef7987eb1333b6b6067cb8292dc062eabbe05734",
        )

    def test_component_purl(self):
        """Unit tests for uSwidComponent, PURL specific"""

        component = uSwidComponent(
            tag_id="pkg:github/tianocore/edk2@202411",
        )
        self.assertEqual(
            component.tag_id,
            "pkg:github/tianocore/edk2@202411",
        )
        self.assertEqual(
            str(component.purl),
            "pkg:github/tianocore/edk2@202411",
        )

    def test_ancestor(self):
        """Unit tests for uSwidComponent ancestors"""
        self.maxDiff = None
        component = uSwidComponent(tag_id="parent")
        component.ancestors.append(uSwidComponent(tag_id="child1"))
        component.ancestors.append(uSwidComponent(tag_id="child2"))

        # CycloneDX export
        jsonstr = uSwidFormatCycloneDX().save(uSwidContainer([component])).decode()
        assert "parent" in jsonstr
        assert "child1" in jsonstr
        assert "child2" in jsonstr

        # CycloneDX import
        component1 = uSwidFormatCycloneDX().load(jsonstr.encode())[0]
        self.assertEqual(component1.tag_id, "parent")
        self.assertEqual(component1.ancestors[0].tag_id, "child1")
        self.assertEqual(component1.ancestors[1].tag_id, "child2")

    def test_component(self):
        """Unit tests for uSwidComponent"""
        self.maxDiff = None
        component = uSwidComponent(
            tag_id="foobarbaz",
            tag_version=5,
            software_name="foo",
            software_version="1.2.3",
        )
        component.version_scheme = uSwidVersionScheme.MULTIPARTNUMERIC
        self.assertEqual(
            str(component),
            'uSwidComponent(tag_id="foobarbaz",tag_version="5",software_name="foo",software_version="1.2.3")',
        )
        entity = uSwidEntity(
            name="test", regid="example.com", roles=[uSwidEntityRole.MAINTAINER]
        )
        component.add_entity(entity)
        self.assertEqual(
            str(component),
            'uSwidComponent(tag_id="foobarbaz",tag_version="5",software_name="foo",software_version="1.2.3"):\n'
            ' - uSwidEntity(regid="example.com",name="test",roles=[MAINTAINER])',
        )

        # SWID XML import
        xml = b"""<?xml version='1.0' encoding='UTF-8'?>
<SoftwareIdentity name="DellBiosConnectNetwork"
tagId="acbd84ff-9898-4922-8ade-dd4bbe2e40ba" tagVersion="1" version="1.5.2"
versionScheme="unknown" xml:lang="en-us"
xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd"
xmlns:SHA256="http://www.w3.org/2001/04/xmlenc#sha256"
xmlns:SHA512="http://www.w3.org/2001/04/xmlenc#sha512"
xmlns:n8060="http://csrc.nist.gov/ns/swid/2015-extensions/1.0">
<Entity name="Dell Technologies" regid="dell.com" role="softwareCreator tagCreator" />
<Link rel="seeAlso" href="http://hughsie.com"/>
<Link rel="license" href="www.gnu.org/licenses/gpl.txt"/>
<Meta product="Fedora" colloquialVersion="29" persistentId="org.hughski.colorhug"
  summary="Linux distribution developed by the community-supported Fedora Project" />
</SoftwareIdentity>"""
        component = uSwidFormatSwid().load(xml).get_default()  # type: ignore
        self.assertEqual(
            str(component),
            'uSwidComponent(tag_id="acbd84ff-9898-4922-8ade-dd4bbe2e40ba",tag_version="1",'
            'software_name="DellBiosConnectNetwork",software_version="1.5.2"):\n'
            ' - uSwidLink(rel="see-also",href="http://hughsie.com")\n'
            ' - uSwidLink(rel="license",href="www.gnu.org/licenses/gpl.txt")\n'
            ' - uSwidEntity(regid="dell.com",name="Dell Technologies",roles=[SOFTWARE_CREATOR,TAG_CREATOR])',
        )
        self.assertEqual(
            component.summary,
            "Linux distribution developed by the community-supported Fedora Project",
        )
        self.assertEqual(component.product, "Fedora")
        self.assertEqual(component.colloquial_version, "29")
        self.assertEqual(component.persistent_id, "org.hughski.colorhug")

        # INI import
        ini = """[uSWID]
tag-id = acbd84ff-9898-4922-8ade-dd4bbe2e40ba
tag-version = 1
software-name = HughskiColorHug.efi
software-version = 1.0.0
persistent-id = org.hughski.colorhug

[uSWID-Entity:TagCreator]
name = Richard Hughes
regid = hughsie.com
extra-roles = Licensor

[uSWID-Entity:ANYTHING_CAN_GO_HERE]
name = Hughski Limited
regid = hughski.com
extra-roles = Aggregator

[uSWID-Link:ANYTHING]
href = https://hughski.com/
rel = see-also
"""
        component = uSwidFormatIni().load(ini.encode()).get_default()  # type: ignore
        self.assertIsNotNone(component)
        self.assertEqual(
            str(component),
            'uSwidComponent(tag_id="acbd84ff-9898-4922-8ade-dd4bbe2e40ba",tag_version="1",'
            'software_name="HughskiColorHug.efi",software_version="1.0.0"):\n'
            ' - uSwidLink(rel="see-also",href="https://hughski.com/")\n'
            ' - uSwidEntity(regid="hughsie.com",name="Richard Hughes",roles=[TAG_CREATOR,LICENSOR])\n'
            ' - uSwidEntity(regid="hughski.com",name="Hughski Limited",roles=[AGGREGATOR])',
        )

        # INI export
        tmp = uSwidFormatIni().save(uSwidContainer([component])).decode()
        assert "uSWID" in tmp
        assert "uSWID-Entity" in tmp
        assert "uSWID-Link" in tmp

        # SWID XML export
        component.colloquial_version = "22905301d08e69473393d94c3e787e4bf0453268"
        self.assertEqual(
            uSwidFormatSwid().save(uSwidContainer([component])),
            b"<?xml version='1.0' encoding='utf-8'?>\n"
            b"<SoftwareIdentity "
            b'xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" '
            b'xmlns:SHA256="http://www.w3.org/2001/04/xmlenc#sha256" '
            b'xmlns:SHA512="http://www.w3.org/2001/04/xmlenc#sha512" '
            b'xmlns:n8060="http://csrc.nist.gov/ns/swid/2015-extensions/1.0" '
            b'xml:lang="en-US" name="HughskiColorHug.efi" tagId="acbd84ff-9898-4922-8ade-dd4bbe2e40ba" '
            b'tagVersion="1" version="1.0.0">\n'
            b'  <Entity name="Richard Hughes" regid="hughsie.com" role="tagCreator licensor"/>\n'
            b'  <Entity name="Hughski Limited" regid="hughski.com" role="aggregator"/>\n'
            b'  <Link href="https://hughski.com/" rel="see-also"/>\n'
            b'  <Meta colloquialVersion="22905301d08e69473393d94c3e787e4bf0453268" '
            b'persistentId="org.hughski.colorhug" '
            b'type="firmware"/>\n'
            b"</SoftwareIdentity>\n",
        )

        # CycloneDX export
        tmp = uSwidFormatCycloneDX().save(uSwidContainer([component])).decode()
        assert "CycloneDX" in tmp
        assert "uSWID" in tmp
        assert "org.hughski.colorhug" in tmp
        assert "22905301d08e69473393d94c3e787e4bf0453268" in tmp
        assert "manufacturer" in tmp

        # SPDX export
        tmp = uSwidFormatSpdx().save(uSwidContainer([component])).decode()
        assert "SPDX" in tmp
        assert "uSWID" in tmp
        assert "supplier" in tmp

    def test_cyclonedx_metadata_component_no_duplicate(self):
        """CycloneDX metadata.component should not duplicate components list"""

        jsonstr = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "MyApp",
                    "version": "1.0",
                    "bom-ref": "myapp",
                },
                "authors": [{"name": "TagCreator"}],
            },
            "components": [
                {
                    "type": "application",
                    "name": "MyApp",
                    "version": "1.0",
                    "bom-ref": "myapp",
                }
            ],
        }
        container = uSwidFormatCycloneDX().load(json.dumps(jsonstr).encode())
        self.assertEqual(len(container), 1)
        component = container[0]
        self.assertEqual(component.tag_id, "myapp")
        self.assertEqual(component.software_name, "MyApp")
        self.assertTrue(
            any(
                e.name == "TagCreator" and uSwidEntityRole.TAG_CREATOR in e.roles
                for e in component.entities
            )
        )

    def test_cyclonedx_metadata_component_only(self):
        """CycloneDX metadata.component should load when components absent"""

        jsonstr = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "MyApp",
                    "version": "1.0",
                    "bom-ref": "myapp",
                },
                "authors": [{"name": "TagCreator"}],
            },
        }
        container = uSwidFormatCycloneDX().load(json.dumps(jsonstr).encode())
        self.assertEqual(len(container), 1)
        component = container[0]
        self.assertEqual(component.tag_id, "myapp")
        self.assertEqual(component.software_name, "MyApp")
        self.assertTrue(
            any(
                e.name == "TagCreator" and uSwidEntityRole.TAG_CREATOR in e.roles
                for e in component.entities
            )
        )

    def test_cyclonedx_metadata_component_with_components(self):
        """CycloneDX metadata.component with extra components yields two entries"""

        jsonstr = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "MyApp",
                    "version": "1.0",
                    "bom-ref": "myapp",
                },
                "authors": [{"name": "TagCreator"}],
            },
            "components": [
                {
                    "type": "library",
                    "name": "MyLib",
                    "version": "2.0",
                    "bom-ref": "mylib",
                }
            ],
        }
        container = uSwidFormatCycloneDX().load(json.dumps(jsonstr).encode())
        self.assertEqual(len(container), 2)
        self.assertIsNotNone(container.get_by_id("myapp"))
        self.assertIsNotNone(container.get_by_id("mylib"))

    def test_parse(self):
        """Unit tests for parsing PURL text"""
        purl = uSwidPurl("pkg:protocol/namespace/name@version?qualifiers#subpath")
        self.assertEqual(purl.scheme, "pkg")
        self.assertEqual(purl.protocol, "protocol")
        self.assertEqual(purl.namespace, "namespace")
        self.assertEqual(purl.name, "name")
        self.assertEqual(purl.version, "version")
        self.assertEqual(purl.qualifiers, "qualifiers")
        self.assertEqual(purl.subpath, "subpath")

        purl = uSwidPurl("pkg:protocol/name")
        self.assertEqual(purl.scheme, "pkg")
        self.assertEqual(purl.protocol, "protocol")
        self.assertEqual(purl.name, "name")

        purl = uSwidPurl("pkg:protocol/name@version")
        self.assertEqual(purl.scheme, "pkg")
        self.assertEqual(purl.protocol, "protocol")
        self.assertEqual(purl.namespace, None)
        self.assertEqual(purl.name, "name")
        self.assertEqual(purl.version, "version")
        self.assertEqual(purl.qualifiers, None)
        self.assertEqual(purl.subpath, None)

        purl = uSwidPurl("pkg:bcbd84ff-9898-4922-8ade-dd4bbe2e40ba@20230808")
        self.assertEqual(purl.scheme, "pkg")
        self.assertEqual(purl.protocol, None)
        self.assertEqual(purl.namespace, None)
        self.assertEqual(purl.name, "bcbd84ff-9898-4922-8ade-dd4bbe2e40ba")
        self.assertEqual(purl.version, "20230808")
        self.assertEqual(purl.qualifiers, None)
        self.assertEqual(purl.subpath, None)

    def test_spdx_single_package(self):
        """Unit tests for SPDX single package import"""
        jsonstr = {
            "spdxVersion": "SPDX-2.3",
            "creationInfo": {"creators": ["Organization: TagCo"]},
            "packages": [
                {
                    "SPDXID": "SPDXRef-pkgA",
                    "name": "pkgA",
                    "versionInfo": "1.2.3",
                    "summary": "Test package A",
                    "licenseDeclared": "BSD-2-Clause",
                    "originator": "Organization: OriginCorp",
                    "supplier": "Organization: SupplyCorp",
                }
            ],
        }
        container = uSwidFormatSpdx().load(json.dumps(jsonstr).encode())
        self.assertEqual(len(container), 1)
        comp = container[0]
        self.assertEqual(comp.tag_id, "pkgA")
        self.assertEqual(comp.software_name, "pkgA")
        self.assertEqual(comp.software_version, "1.2.3")
        # licenses extracted
        lic_ids = sorted(
            {l.spdx_id for l in comp.links if l.rel == uSwidLinkRel.LICENSE}
        )
        self.assertEqual(lic_ids, ["BSD-2-Clause"])
        # entity roles
        licensor_names = [
            e.name for e in comp.entities if uSwidEntityRole.LICENSOR in e.roles
        ]
        creator_names = [
            e.name for e in comp.entities if uSwidEntityRole.SOFTWARE_CREATOR in e.roles
        ]
        tag_creator_names = [
            e.name for e in comp.entities if uSwidEntityRole.TAG_CREATOR in e.roles
        ]
        self.assertEqual(licensor_names, ["SupplyCorp"])
        self.assertEqual(creator_names, ["OriginCorp"])
        self.assertEqual(tag_creator_names, ["TagCo"])

    def test_spdx_get_graph_nodes_by_type_graph_not_present(self):
        """SPDX 3.0 graph helper should handle missing graph"""
        self.assertIsNone(_get_graph_nodes_by_type({}, "CreationInfo"))

    def test_spdx_get_graph_nodes_by_type_graph_is_empty(self):
        """SPDX 3.0 graph helper should handle empty graph"""
        data: dict[str, Any] = {"@graph": []}
        nodes = _get_graph_nodes_by_type(data, "CreationInfo")
        self.assertEqual(nodes, [])

    def test_spdx_get_graph_nodes_by_type(self):
        """SPDX 3.0 graph helper should filter nodes by type"""

        jsonstr = {
            "@graph": [
                {"type": "CreationInfo", "specVersion": "SPDX-3.0.1"},
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/Package1",
                },
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/Package2",
                },
                {"type": ["CreationInfo"]},  # ignore non-string type fields
                "not-a-dict",  # ignore non-dict entries
                {"name": "no-type"},  # ignore dicts without a type field
            ]
        }
        nodes = _get_graph_nodes_by_type(jsonstr, "software_Package")
        self.assertEqual(len(nodes), 2)
        self.assertEqual(_get_graph_nodes_by_type(jsonstr, "nonexistent_Node"), [])

    def test_spdx_detect_json_version_invalid_version(self):
        """SPDX JSON version detection should raise for invalid version"""
        with self.assertRaises(NotSupportedError):
            _detect_spdx_json_version({"invalid": "version"})

    def test_spdx_detect_json_version_2_3(self):
        """SPDX JSON version detection supports 2.3 format"""
        jsonstr = {
            "spdxVersion": "SPDX-2.3",
            "creationInfo": {"creators": ["Organization: TagCo"]},
            "packages": [
                {
                    "SPDXID": "SPDXRef-pkgA",
                    "name": "pkgA",
                    "versionInfo": "1.2.3",
                    "summary": "Test package A",
                    "licenseDeclared": "BSD-2-Clause",
                    "originator": "Organization: OriginCorp",
                    "supplier": "Organization: SupplyCorp",
                }
            ],
        }
        self.assertEqual(_detect_spdx_json_version(jsonstr), "2.3")

    def test_spdx_detect_json_version_3_0_specVersion(self):
        """SPDX JSON version detection supports 3.0 format"""
        # explicit SPDX 3.0 through CreationInfo node
        jsonstr = {
            "@graph": [
                {"type": "CreationInfo", "specVersion": "SPDX-3.0.1"},
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/Package1",
                },
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/Package2",
                },
            ]
        }
        self.assertEqual(_detect_spdx_json_version(jsonstr), "3.0")

    def test_spdx_detect_json_version_3_0_fallback(self):
        """SPDX JSON version detection supports 3.0 format fallback"""
        # fallback SPDX 3.0 if @graph exists but specVersion is absent/malformed
        self.assertEqual(_detect_spdx_json_version({"@graph": []}), "3.0")

    def test_spdx_load_2_3(self):
        """load() should route data to the right SPDX loader by detected version"""

        class _TestFormatSpdx(uSwidFormatSpdx):
            _called: Optional[str] = None

            def _load_spdx23(self, data: dict[str, Any]) -> uSwidContainer:
                self._called = "2.3"
                return uSwidContainer([uSwidComponent(tag_id="from23")])

            def _load_spdx30(self, data: dict[str, Any]) -> uSwidContainer:
                self._called = "3.0"
                return uSwidContainer([uSwidComponent(tag_id="from30")])

        jsonstr = {
            "spdxVersion": "SPDX-2.3",
            "creationInfo": {"creators": ["Organization: TagCo"]},
            "packages": [
                {
                    "SPDXID": "SPDXRef-pkgA",
                    "name": "pkgA",
                    "versionInfo": "1.2.3",
                    "summary": "Test package A",
                    "licenseDeclared": "BSD-2-Clause",
                    "originator": "Organization: OriginCorp",
                    "supplier": "Organization: SupplyCorp",
                }
            ],
        }

        # SPDX 2.3 document uses _load_spdx23
        fmt_23 = _TestFormatSpdx()
        container_23 = fmt_23.load(json.dumps(jsonstr).encode())
        self.assertEqual(fmt_23.version, "2.3")
        self.assertEqual(fmt_23._called, "2.3")
        self.assertEqual(container_23[0].tag_id, "from23")

    def test_spdx_load_3_0(self):
        """load() should route data to the right SPDX loader by detected version"""

        class _TestFormatSpdx(uSwidFormatSpdx):
            _called: Optional[str] = None

            def _load_spdx23(self, data: dict[str, Any]) -> uSwidContainer:
                self._called = "2.3"
                return uSwidContainer([uSwidComponent(tag_id="from23")])

            def _load_spdx30(self, data: dict[str, Any]) -> uSwidContainer:
                self._called = "3.0"
                return uSwidContainer([uSwidComponent(tag_id="from30")])

        jsonstr = {
            "@graph": [
                {"type": "CreationInfo", "specVersion": "SPDX-3.0.1"},
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/Package1",
                },
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/Package2",
                },
            ]
        }

        # SPDX 3.0 document uses _load_spdx30
        fmt_30 = _TestFormatSpdx()
        container_30 = fmt_30.load(json.dumps(jsonstr).encode())
        self.assertEqual(fmt_30.version, "3.0")
        self.assertEqual(fmt_30._called, "3.0")
        self.assertEqual(container_30[0].tag_id, "from30")

    def test_spdx30_load_single_node(self):
        """SPDX 3.0 single node loader should map fields and entity refs"""
        fmt = uSwidFormatSpdx()

        data = {
            "@graph": [
                {
                    "type": "CreationInfo",
                    "@id": "_:creationinfo",
                    "createdBy": "http://spdx.example.com/agents/person",
                    "specVersion": "3.0.1",
                },
                {
                    "type": "Person",
                    "spdxId": "http://spdx.example.com/agents/person",
                    "name": "FirstName LastName",
                    "creationInfo": "_:creationinfo",
                },
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/pkg/A",
                    "name": "pkgA",
                    "software_packageVersion": "1.0.0",
                    "originatedBy": "http://spdx.example.com/agents/person",
                    "suppliedBy": "http://spdx.example.com/agents/person",
                    "creationInfo": "_:creationinfo",
                },
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/pkg/B",
                    "name": "pkgB",
                    "software_packageVersion": "2.0.0",
                    "originatedBy": "http://spdx.example.com/agents/person",
                    "creationInfo": "_:creationinfo",
                },
                {
                    "type": "software_File",
                    "spdxId": "http://spdx.example.com/file/C",
                    "name": "fileC",
                    "originatedBy": "http://spdx.example.com/agents/person",
                    "creationInfo": "_:creationinfo",
                },
            ]
        }
        nodes_by_id: dict[str, dict[str, Any]] = {}
        for node in data["@graph"]:
            node_id = node.get("spdxId") or node.get("@id")
            if node_id:
                nodes_by_id[node_id] = node

        # select arbitrary package node to test _load_single_node
        package_node = data["@graph"][2]

        comp = fmt._load_single_node(package_node, nodes_by_id)

        # assert that the component fields are mapped correctly from the SPDX node
        self.assertEqual(comp.tag_id, package_node["spdxId"])
        self.assertEqual(comp.software_name, package_node["name"])
        self.assertEqual(comp.software_version, package_node["software_packageVersion"])

        # suppliedBy
        licensor_names = [
            e.name for e in comp.entities if uSwidEntityRole.LICENSOR in e.roles
        ]
        # originatedBy
        creator_names = [
            e.name for e in comp.entities if uSwidEntityRole.SOFTWARE_CREATOR in e.roles
        ]
        # createdBy
        tag_creator_names = [
            e.name for e in comp.entities if uSwidEntityRole.TAG_CREATOR in e.roles
        ]
        self.assertEqual(licensor_names, ["FirstName LastName"])
        self.assertEqual(creator_names, ["FirstName LastName"])
        self.assertEqual(tag_creator_names, ["FirstName LastName"])

    def test_spdx30_load_requires_graph_list(self):
        """SPDX 3.0 loader should reject documents without a graph list"""
        fmt = uSwidFormatSpdx()
        data = {"@graph": {"type": "software_Package"}}
        with self.assertRaises(NotSupportedError):
            fmt._load_spdx30(data)

    def test_spdx30_load_graph_packages(self):
        """SPDX 3.0 loader should import software_Package nodes only"""
        fmt = uSwidFormatSpdx()
        data = {
            "@graph": [
                {
                    "type": "CreationInfo",
                    "@id": "_:creationinfo",
                    "createdBy": "http://spdx.example.com/agents/person",
                    "specVersion": "3.0.1",
                },
                {
                    "type": "Person",
                    "spdxId": "http://spdx.example.com/agents/person",
                    "name": "FirstName LastName",
                    "creationInfo": "_:creationinfo",
                },
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/pkg/A",
                    "name": "pkgA",
                    "software_packageVersion": "1.0.0",
                    "originatedBy": "http://spdx.example.com/agents/person",
                    "suppliedBy": "http://spdx.example.com/agents/person",
                    "creationInfo": "_:creationinfo",
                },
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/pkg/B",
                    "name": "pkgB",
                    "software_packageVersion": "2.0.0",
                    "originatedBy": "http://spdx.example.com/agents/person",
                    "creationInfo": "_:creationinfo",
                },
                {
                    "type": "software_File",
                    "spdxId": "http://spdx.example.com/file/C",
                    "name": "fileC",
                    "originatedBy": "http://spdx.example.com/agents/person",
                    "creationInfo": "_:creationinfo",
                },
                {"type": "Element", "spdxId": "http://spdx.example.com/notpkg"},
                "not-a-dict",
            ]
        }
        container = fmt._load_spdx30(data)
        self.assertEqual(len(container), 2)

    def test_spdx30_relationship_depends_on_adds_link(self):
        """depends_on helper should add COMPONENT link from source to target"""
        fmt = uSwidFormatSpdx()
        src = uSwidComponent(tag_id="http://spdx.example.com/pkg/A")
        tgt = uSwidComponent(tag_id="http://spdx.example.com/pkg/B")
        components_by_spdxid = {
            "http://spdx.example.com/pkg/A": src,
            "http://spdx.example.com/pkg/B": tgt,
        }

        fmt._load_spdx30_relationship_depends_on(
            "http://spdx.example.com/pkg/A",
            ["http://spdx.example.com/pkg/B"],
            components_by_spdxid,
        )

        self.assertTrue(
            any(
                link.rel == uSwidLinkRel.COMPONENT
                and link.href == "http://spdx.example.com/pkg/B"
                for link in src.links
            )
        )

    def test_spdx30_relationship_depends_on_ignores_missing_nodes(self):
        """depends_on helper should ignore unknown source/targets"""
        fmt = uSwidFormatSpdx()
        src = uSwidComponent(tag_id="http://spdx.example.com/pkg/A")
        tgt = uSwidComponent(tag_id="http://spdx.example.com/pkg/B")
        components_by_spdxid = {
            "http://spdx.example.com/pkg/A": src,
            "http://spdx.example.com/pkg/B": tgt,
        }

        # attempt to link unknown source
        fmt._load_spdx30_relationship_depends_on(
            "http://spdx.example.com/pkg/C",
            ["http://spdx.example.com/pkg/B"],
            components_by_spdxid,
        )
        self.assertEqual(len(src.links), 0)

    def test_spdx30_relationships_parsing_and_filtering(self):
        """relationship parser should accept DEPENDS_ON and skip invalid nodes"""
        fmt = uSwidFormatSpdx()
        src = uSwidComponent(tag_id="http://spdx.example.com/pkg/A")
        tgt_b = uSwidComponent(tag_id="http://spdx.example.com/pkg/B")
        tgt_c = uSwidComponent(tag_id="http://spdx.example.com/pkg/C")
        components_by_spdxid = {
            "http://spdx.example.com/pkg/A": src,
            "http://spdx.example.com/pkg/B": tgt_b,
            "http://spdx.example.com/pkg/C": tgt_c,
        }

        graph: list[dict[str, Any]] = [
            {
                "type": "Relationship",
                "relationshipType": "depends_on",
                "from": "http://spdx.example.com/pkg/A",
                "to": "http://spdx.example.com/pkg/B",
            },
            {
                "type": "Relationship",
                "relationshipType": "Depends_On",
                "from": "http://spdx.example.com/pkg/A",
                "to": ["http://spdx.example.com/pkg/C", 123, None],
            },
            {
                "type": "Relationship",
                "relationshipType": "DESCRIBES",
                "from": "http://spdx.example.com/pkg/A",
                "to": "http://spdx.example.com/pkg/B",
            },
            {"type": "Relationship", "relationshipType": 123, "from": "x", "to": "y"},
            {"type": "Relationship", "relationshipType": "DEPENDS_ON", "from": ["x"], "to": "y"},
            {"type": "Relationship", "relationshipType": "DEPENDS_ON", "from": "x", "to": 999},
            {"type": "NotRelationship", "relationshipType": "DEPENDS_ON", "from": "x", "to": "y"},
        ]

        fmt._load_spdx30_relationships(graph, components_by_spdxid)
        actual = [
            link.href for link in src.links if link.rel == uSwidLinkRel.COMPONENT
        ]
        expected = [
            "http://spdx.example.com/pkg/B",
            "http://spdx.example.com/pkg/C",
        ]
        self.assertEqual(sorted(actual), sorted(expected))

    def test_spdx30_load_packages_with_relationships(self):
        """_load_spdx30 should wire load dependency relationships for each component"""
        fmt = uSwidFormatSpdx()
        data = {
            "@graph": [
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/pkg/A",
                    "name": "pkgA",
                    "software_packageVersion": "1.0.0",
                },
                {
                    "type": "software_Package",
                    "spdxId": "http://spdx.example.com/pkg/B",
                    "name": "pkgB",
                    "software_packageVersion": "2.0.0",
                },
                {
                    "type": "Relationship",
                    "relationshipType": "DEPENDS_ON",
                    "from": "http://spdx.example.com/pkg/A",
                    "to": "http://spdx.example.com/pkg/B",
                },
            ]
        }

        container = fmt._load_spdx30(data)

        # expect 2 packages
        self.assertEqual(len(container), 2)
        pkg_a = next(c for c in container if c.tag_id == "http://spdx.example.com/pkg/A")
        self.assertTrue(
            any(
                link.rel == uSwidLinkRel.COMPONENT
                and link.href == "http://spdx.example.com/pkg/B"
                for link in pkg_a.links
            )
        )

    def test_spdx30_camel_case_depends_on_adds_component_link(self):
        """A dependsOn relationship should be a valid relationship type."""
        fmt = uSwidFormatSpdx()
        src_id = "http://spdx.example.com/pkg/A"
        tgt_id = "http://spdx.example.com/pkg/B"
        src = uSwidComponent(tag_id=src_id)
        tgt = uSwidComponent(tag_id=tgt_id)

        components_by_spdxid = {
            "http://spdx.example.com/pkg/A": src,
            "http://spdx.example.com/pkg/B": tgt,
        }

        fmt._load_spdx30_relationships(
            [
                {
                    "type": "Relationship",
                    "relationshipType": "dependsOn",
                    "from": src_id,
                    "to": tgt_id,
                }
            ],
            components_by_spdxid,
        )

        # Check that the source component has a link to the target component
        self.assertEqual(
            [(link.rel, link.href) for link in src.links],
            [(uSwidLinkRel.COMPONENT, tgt_id)],
        )

    def test_spdx_multiple_packages_with_dep(self):
        """Unit tests for SPDX multiple packages with dependencies"""
        jsonstr: dict[str, Any] = {
            "spdxVersion": "SPDX-2.3",
            "creationInfo": {"creators": ["Organization: TagCo"]},
            "packages": [
                {
                    "SPDXID": "SPDXRef-libX",
                    "name": "libX",
                    "versionInfo": "2.0.0",
                    "licenseDeclared": "BSD-2-Clause",
                },
                {
                    "SPDXID": "SPDXRef-appY",
                    "name": "appY",
                    "versionInfo": "5.1",
                    "licenseDeclared": "GPL-3.0-only",
                },
            ],
            "relationships": [
                {
                    "spdxElementId": "SPDXRef-appY",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": "SPDXRef-libX",
                }
            ],
        }
        container = uSwidFormatSpdx().load(json.dumps(jsonstr).encode())
        self.assertEqual(len(container), 2)
        lib = next(c for c in container if c.tag_id == "libX")
        app = next(c for c in container if c.tag_id == "appY")
        # dependency represented as COMPONENT link to libX (per current implementation fallback)
        self.assertTrue(
            any(l.rel == uSwidLinkRel.COMPONENT and l.href == "libX" for l in app.links)
        )
        # license links exist
        app_lic = [l.spdx_id for l in app.links if l.rel == uSwidLinkRel.LICENSE]
        lib_lic = [l.spdx_id for l in lib.links if l.rel == uSwidLinkRel.LICENSE]
        self.assertEqual(app_lic, ["GPL-3.0-only"])
        self.assertEqual(lib_lic, ["BSD-2-Clause"])
        # TAG_CREATOR added from creationInfo
        self.assertTrue(
            any(
                e.name == "TagCo" and uSwidEntityRole.TAG_CREATOR in e.roles
                for e in app.entities
            )
        )

    def test_spdx_duplicate_spdxid_unique_namespace(self):
        """Duplicate SPDXIDs should be unique when documentNamespace differs"""
        json_a = {
            "spdxVersion": "SPDX-2.3",
            "documentNamespace": "urn:uuid:11111111-1111-1111-1111-111111111111",
            "creationInfo": {"creators": ["Organization: TagCo"]},
            "packages": [
                {
                    "SPDXID": "SPDXRef-dupPkg",
                    "name": "dupPkg",
                    "versionInfo": "1.0",
                }
            ],
        }
        json_b = {
            "spdxVersion": "SPDX-2.3",
            "documentNamespace": "urn:uuid:22222222-2222-2222-2222-222222222222",
            "creationInfo": {"creators": ["Organization: TagCo"]},
            "packages": [
                {
                    "SPDXID": "SPDXRef-dupPkg",
                    "name": "dupPkg",
                    "versionInfo": "2.0",
                }
            ],
        }

        fmt = uSwidFormatSpdx()
        container_a = fmt.load(json.dumps(json_a).encode())
        container_b = fmt.load(json.dumps(json_b).encode())

        # consolidate into one container to simulate merged SBOMs
        merged = uSwidContainer()
        for comp in list(container_a) + list(container_b):
            if comp.tag_id and not merged.get_by_id(comp.tag_id):
                merged.append(comp)

        self.assertEqual(len(merged), 2)
        self.assertIsNotNone(
            merged.get_by_id("11111111-1111-1111-1111-111111111111:dupPkg")
        )
        self.assertIsNotNone(
            merged.get_by_id("22222222-2222-2222-2222-222222222222:dupPkg")
        )

    def test_uswid_lzma_alone(self):
        """Unit tests for uSwidFormatUswid LZMA_ALONE compression"""

        component = uSwidComponent(
            tag_id="foobarbaz", software_name="foo", software_version="1.2.3"
        )
        component.add_entity(
            uSwidEntity(name="test", roles=[uSwidEntityRole.TAG_CREATOR])
        )
        container = uSwidContainer([component])

        # written with a v3 header and the legacy .lzma container
        blob = uSwidFormatUswid(
            compression=uSwidPayloadCompression.LZMA_ALONE
        ).save(container)
        self.assertEqual(blob[16], 3)
        self.assertEqual(int.from_bytes(blob[17:19], "little"), 25)
        self.assertEqual(blob[23], 0x01)
        self.assertEqual(blob[24], 3)
        self.assertEqual(blob[25], 0x5D)
        fmt = uSwidFormatUswid()
        container2 = fmt.load(blob)
        self.assertEqual(fmt.compression, uSwidPayloadCompression.LZMA_ALONE)
        self.assertEqual(container2[0].tag_id, "foobarbaz")

        # .lzma with an explicit size and no end marker, as written for EDK2
        payload = bytes.fromhex(
            "5d000080003700000000000000005383c852aaa5e09fbc9b40ce7c566ba3"
            "3468a991d4f0b9e001eeb372d9c8344c7442dc0f9746a6bba44e77f9fd9d"
            "187a41570d4986ca2e544bf46d0000"
        )
        blob = (
            struct.pack("<16sBHIBB", USWID_HEADER_MAGIC, 3, 25, len(payload), 1, 3)
            + payload
        )
        container2 = uSwidFormatUswid().load(blob)
        self.assertEqual(container2[0].tag_id, "foobarbaz")

        # an .xz payload is not accepted as LZMA_ALONE
        payload = lzma.compress(b"\x00" * 16)
        blob = (
            struct.pack("<16sBHIBB", USWID_HEADER_MAGIC, 3, 25, len(payload), 1, 3)
            + payload
        )
        with self.assertRaises(NotSupportedError):
            uSwidFormatUswid().load(blob)

        # LZMA still reads both containers
        payload = lzma.compress(
            uSwidFormatCoswid().save(container), format=lzma.FORMAT_ALONE
        )
        blob = (
            struct.pack("<16sBHIBB", USWID_HEADER_MAGIC, 3, 25, len(payload), 1, 2)
            + payload
        )
        container2 = uSwidFormatUswid().load(blob)
        self.assertEqual(container2[0].tag_id, "foobarbaz")

    def test_uswid_source_guid(self):
        """Unit tests for uSwidFormatUswid source GUID"""

        component = uSwidComponent(
            tag_id="foobarbaz", software_name="foo", software_version="1.2.3"
        )
        component.add_entity(
            uSwidEntity(name="test", roles=[uSwidEntityRole.TAG_CREATOR])
        )
        container = uSwidContainer([component])
        source_guid = "12345678-1234-5678-1234-567812345678"

        # no GUID, so use the older header version
        blob = uSwidFormatUswid().save(container)
        self.assertEqual(blob[16], 2)
        fmt = uSwidFormatUswid()
        fmt.load(blob)
        self.assertEqual(fmt.source_guids, [])

        # GUID set, stored in the EFI_GUID layout
        blob = uSwidFormatUswid(source_guids=[source_guid]).save(container)
        self.assertEqual(blob[16], 5)
        self.assertEqual(int.from_bytes(blob[17:19], "little"), 42)
        self.assertEqual(
            blob[26:42],
            b"\x78\x56\x34\x12\x34\x12\x78\x56\x12\x34\x56\x78\x12\x34\x56\x78",
        )
        fmt = uSwidFormatUswid()
        container2 = fmt.load(blob)
        self.assertEqual(fmt.source_guids, [source_guid])
        self.assertEqual(fmt.format, uSwidPayloadFormat.COSWID)
        self.assertEqual(container2[0].tag_id, "foobarbaz")

        # GUID set with LZMA compression
        fmt = uSwidFormatUswid(
            compression=uSwidPayloadCompression.LZMA,
            source_guids=[source_guid],
        )
        blob = fmt.save(container)
        fmt = uSwidFormatUswid()
        container2 = fmt.load(blob)
        self.assertEqual(fmt.source_guids, [source_guid])
        self.assertEqual(fmt.compression, uSwidPayloadCompression.LZMA)
        self.assertEqual(fmt.format, uSwidPayloadFormat.COSWID)
        self.assertEqual(container2[0].tag_id, "foobarbaz")

        # the CLI keeps the loaded GUID unless overridden
        with tempfile.TemporaryDirectory(prefix="uswid-test-source-guid-") as tmp_path:
            with open(os.path.join(tmp_path, "in.uswid"), "wb") as f:
                f.write(uSwidFormatUswid(source_guids=[source_guid]).save(container))
            for args, expected in [
                ([], [source_guid]),
                (
                    ["--source-guid", "87654321-4321-8765-4321-876543218765"],
                    ["87654321-4321-8765-4321-876543218765"],
                ),
            ]:
                subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "uswid.cli",
                        "--load",
                        os.path.join(tmp_path, "in.uswid"),
                        "--save",
                        os.path.join(tmp_path, "out.uswid"),
                    ]
                    + args,
                    check=True,
                    capture_output=True,
                )
                fmt = uSwidFormatUswid()
                with open(os.path.join(tmp_path, "out.uswid"), "rb") as f:
                    fmt.load(f.read())
                self.assertEqual(fmt.source_guids, expected)

            # every section is considered, not just the last one loaded
            other_guid = "87654321-4321-8765-4321-876543218765"
            blob_guid = uSwidFormatUswid(source_guids=[source_guid]).save(container)
            blob_other = uSwidFormatUswid(source_guids=[other_guid]).save(container)
            blob_none = uSwidFormatUswid().save(container)
            for blobs, guids, expected in [
                ([blob_guid, blob_none], [source_guid], [source_guid]),
                ([blob_guid, blob_guid], [source_guid], [source_guid]),
                ([blob_guid, blob_other], [source_guid, other_guid], []),
            ]:
                fmt = uSwidFormatUswid()
                fmt.load(b"".join(blobs))
                self.assertEqual(fmt.source_guids, guids)
                with open(os.path.join(tmp_path, "in.uswid"), "wb") as f:
                    f.write(b"".join(blobs))
                subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "uswid.cli",
                        "--load",
                        os.path.join(tmp_path, "in.uswid"),
                        "--save",
                        os.path.join(tmp_path, "out.uswid"),
                    ],
                    check=True,
                    capture_output=True,
                )
                fmt = uSwidFormatUswid()
                with open(os.path.join(tmp_path, "out.uswid"), "rb") as f:
                    fmt.load(f.read())
                self.assertEqual(fmt.source_guids, expected)

        # invalid GUID
        with self.assertRaises(NotSupportedError):
            uSwidFormatUswid(source_guids=["not-a-guid"]).save(container)

        # only one source GUID can be written
        with self.assertRaises(NotSupportedError):
            uSwidFormatUswid(
                source_guids=[source_guid, "87654321-4321-8765-4321-876543218765"]
            ).save(container)

    def test_coswid_load_entity_invalid_role(self):
        """Unknown coSWID entity roles are ignored"""
        entity = uSwidEntity()
        uSwidFormatCoswid()._load_entity(
            entity,
            {uSwidGlobalMap.ENTITY_NAME: "foo", uSwidGlobalMap.ROLE: [1, 99]},
        )
        self.assertEqual(entity.name, "foo")
        self.assertEqual(entity.roles, [uSwidEntityRole.TAG_CREATOR])

    def test_coswid_load_version_scheme(self):
        """coSWID version schemes are loaded as an enum"""
        component = uSwidComponent(tag_id="foo", software_version="1.2.3")
        component.version_scheme = uSwidVersionScheme.SEMVER
        component.add_entity(
            uSwidEntity(name="test", roles=[uSwidEntityRole.TAG_CREATOR])
        )
        blob = uSwidFormatCoswid().save(uSwidContainer([component]))
        component2 = uSwidFormatCoswid().load(blob)[0]
        self.assertIsInstance(component2.version_scheme, uSwidVersionScheme)
        self.assertEqual(component2.version_scheme, uSwidVersionScheme.SEMVER)
        self.assertEqual(str(component2.version_scheme), "semver")

    def test_cyclonedx_load_swid_tag_id(self):
        """CycloneDX components without a bom-ref use swid.tagId"""
        root = {
            "bomFormat": "CycloneDX",
            "version": 1,
            "components": [
                {"name": "a", "version": "1.0", "swid": {"tagId": "my-tag"}},
                {"name": "b", "version": "1.0"},
            ],
        }
        container = uSwidFormatCycloneDX().load(json.dumps(root).encode())
        self.assertEqual(container[0].tag_id, "my-tag")
        self.assertTrue(container[1].tag_id)

    def test_cyclonedx_load_no_version(self):
        """CycloneDX documents without the optional version can be loaded"""
        root: Any = {
            "bomFormat": "CycloneDX",
            "components": [{"bom-ref": "foo", "name": "a", "version": "1.0"}],
        }
        container = uSwidFormatCycloneDX().load(json.dumps(root).encode())
        self.assertEqual(container[0].tag_id, "foo")
        uSwidFormatCycloneDX().save(container)

        # a swid entry without a tagVersion
        root["components"][0]["swid"] = {"tagId": "foo"}
        container = uSwidFormatCycloneDX().load(json.dumps(root).encode())
        self.assertEqual(container[0].tag_version, 0)
        uSwidFormatCycloneDX().save(container)

    def test_cyclonedx_dependencies(self):
        """CycloneDX dependencies are saved as an array, and strings still load"""
        component_foo = uSwidComponent(tag_id="foo", software_name="foo")
        component_bar = uSwidComponent(tag_id="bar", software_name="bar")
        component_baz = uSwidComponent(tag_id="baz", software_name="baz")
        component_foo.add_link(uSwidLink(rel=uSwidLinkRel.COMPONENT, href="bar"))
        component_foo.add_link(uSwidLink(rel=uSwidLinkRel.COMPONENT, href="baz"))
        container = uSwidContainer([component_foo, component_bar, component_baz])
        root = json.loads(uSwidFormatCycloneDX().save(container))
        self.assertEqual(
            root["dependencies"], [{"ref": "foo", "dependsOn": ["bar", "baz"]}]
        )
        component = uSwidFormatCycloneDX().load(json.dumps(root).encode())[0]
        self.assertEqual([link.href for link in component.links], ["bar", "baz"])

        # older versions of uSWID saved a string
        root["dependencies"] = [{"ref": "foo", "dependsOn": "bar"}]
        component = uSwidFormatCycloneDX().load(json.dumps(root).encode())[0]
        self.assertEqual([link.href for link in component.links], ["bar"])

    def test_cyclonedx_evidence_roundtrip(self):
        """CycloneDX evidence is saved as root annotations and loaded back"""
        component = uSwidComponent(tag_id="foo", software_version="1.2.3")
        component.add_evidence(
            uSwidEvidence(
                date=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                device_id="dev",
            )
        )
        blob = uSwidFormatCycloneDX().save(uSwidContainer([component]))
        root = json.loads(blob)
        self.assertEqual(root["annotations"][0]["subjects"], ["foo"])
        self.assertNotIn("annotations", root["components"][0])
        component2 = uSwidFormatCycloneDX().load(blob)[0]
        self.assertEqual(len(component2.evidences), 1)
        self.assertEqual(component2.evidences[0].device_id, "dev")
        self.assertEqual(
            component2.evidences[0].date,
            datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
        )

        # the annotator is an object, and the timestamp and text are required
        annotation = root["annotations"][0]
        self.assertEqual(annotation["annotator"]["component"]["name"], "uSWID")
        self.assertEqual(annotation["timestamp"], "2026-01-01T00:00:00+00:00")
        self.assertEqual(annotation["text"], "dev")
        component_nodate = uSwidComponent(tag_id="bar", software_version="1.2.3")
        component_nodate.add_evidence(uSwidEvidence())
        fmt = uSwidFormatCycloneDX()
        fmt.timestamp = "2025-01-01T00:00:00+00:00"
        annotation = json.loads(fmt.save(uSwidContainer([component_nodate])))[
            "annotations"
        ][0]
        self.assertEqual(annotation["timestamp"], "2025-01-01T00:00:00+00:00")
        self.assertEqual(annotation["text"], "")

        # subjects use the bom-ref, even when the tag ID is converted
        root = {
            "bomFormat": "CycloneDX",
            "components": [{"bom-ref": "swid:foo", "name": "a", "version": "1.0"}],
            "annotations": [
                {
                    "subjects": ["swid:foo"],
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "text": "dev",
                }
            ],
        }
        component4 = uSwidFormatCycloneDX().load(json.dumps(root).encode())[0]
        self.assertNotEqual(component4.tag_id, "swid:foo")
        self.assertEqual(component4.evidences[0].device_id, "dev")

        # annotations without a timestamp or bom-ref are fine
        root = {
            "bomFormat": "CycloneDX",
            "components": [{"bom-ref": "foo", "name": "a", "version": "1.0"}],
            "annotations": [{"subjects": ["foo"], "text": "dev"}],
        }
        component3 = uSwidFormatCycloneDX().load(json.dumps(root).encode())[0]
        self.assertEqual(component3.evidences[0].device_id, "dev")

        # components without a tag ID get a reference for the annotation
        component5 = uSwidComponent(software_name="a", software_version="1.0")
        component5.add_evidence(uSwidEvidence(device_id="dev"))
        root = json.loads(uSwidFormatCycloneDX().save(uSwidContainer([component5])))
        self.assertTrue(root["components"][0]["bom-ref"])
        self.assertEqual(
            root["annotations"][0]["subjects"], [root["components"][0]["bom-ref"]]
        )
        component5 = uSwidFormatCycloneDX().load(json.dumps(root).encode())[0]
        self.assertEqual(component5.evidences[0].device_id, "dev")
        self.assertIsNone(component3.evidences[0].date)

    def test_spdx_save_sha1(self):
        """SPDX exports SHA-1 checksums with the correct algorithm"""
        self.assertEqual(_convert_hash_alg_id(uSwidHashAlg.SHA1), "SHA1")
        self.assertEqual(_convert_hash_alg_id(uSwidHashAlg.SHA256), "SHA256")

    def test_spdx_save_created_utc(self):
        """SPDX creation time is in UTC"""
        component = uSwidComponent(tag_id="foo", software_version="1.2.3")
        root = json.loads(uSwidFormatSpdx().save(uSwidContainer([component])))
        created = datetime.datetime.strptime(
            root["creationInfo"]["created"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertLess(abs((now - created).total_seconds()), 60)

    def test_spdx_save_name(self):
        """SPDX package names roundtrip using the software name"""
        component = uSwidComponent(
            tag_id="foo", software_name="mylib", software_version="1.2.3"
        )
        component.product = "Acme Product"
        blob = uSwidFormatSpdx().save(uSwidContainer([component]))
        self.assertEqual(json.loads(blob)["packages"][0]["name"], "mylib")
        self.assertEqual(uSwidFormatSpdx().load(blob)[0].software_name, "mylib")

        # the product is used when there is no software name
        component = uSwidComponent(tag_id="foo", software_version="1.2.3")
        component.product = "Acme Product"
        blob = uSwidFormatSpdx().save(uSwidContainer([component]))
        self.assertEqual(json.loads(blob)["packages"][0]["name"], "Acme Product")

    def test_pkgconfig_load_colon(self):
        """pkg-config values may contain a colon"""
        component = uSwidFormatPkgconfig().load(
            b"Name: foo\nVersion: 1.2.3\nDescription: Foo: a library\n"
        )[0]
        self.assertEqual(component.summary, "Foo: a library")

    def test_pkgconfig_load_path(self):
        """pkg-config files use the filename as the tag ID"""
        component = uSwidFormatPkgconfig().load(
            b"Name: foo\nVersion: 1.2.3\n", path="/usr/lib64/pkgconfig/libfoo.pc"
        )[0]
        self.assertEqual(component.tag_id, "libfoo")
        self.assertEqual(component.type, uSwidComponentType.LIBRARY)

    def test_goswid_persistent_id_roundtrip(self):
        """goSWID persistent IDs are saved and loaded"""
        component = uSwidComponent(
            tag_id="foo", software_name="foo", software_version="1.2.3"
        )
        component.persistent_id = "com.example.foo"
        component.add_entity(
            uSwidEntity(name="test", roles=[uSwidEntityRole.TAG_CREATOR])
        )
        blob = uSwidFormatGoswid().save(uSwidContainer([component]))
        component2 = uSwidFormatGoswid().load(blob)[0]
        self.assertEqual(component2.persistent_id, "com.example.foo")

    def test_goswid_load_entity_no_role(self):
        """goSWID entities without a role can be loaded"""
        entity = uSwidEntity()
        uSwidFormatGoswid()._load_entity(entity, {"entity-name": "foo"})
        self.assertEqual(entity.name, "foo")
        self.assertEqual(entity.roles, [])

    def test_uswid_load_old_header_format(self):
        """Older uSWID headers always use a coSWID payload"""
        component = uSwidComponent(
            tag_id="foobarbaz", software_name="foo", software_version="1.2.3"
        )
        component.add_entity(
            uSwidEntity(name="test", roles=[uSwidEntityRole.TAG_CREATOR])
        )
        blob = uSwidFormatUswid().save(uSwidContainer([component]))
        self.assertEqual(blob[16], 2)
        fmt = uSwidFormatUswid(fmt=uSwidPayloadFormat.CYCLONEDX)
        container = fmt.load(blob)
        self.assertEqual(fmt.format, uSwidPayloadFormat.COSWID)
        self.assertEqual(container[0].tag_id, "foobarbaz")

    def test_container_roundtrip_evidence(self):
        """Roundtripping components with evidence works"""
        component = uSwidComponent(
            tag_id="foo", software_name="foo", software_version="1.2.3"
        )
        component.add_entity(
            uSwidEntity(name="test", roles=[uSwidEntityRole.TAG_CREATOR])
        )
        component.add_evidence(
            uSwidEvidence(
                date=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                device_id="dev",
            )
        )
        with contextlib.redirect_stdout(io.StringIO()) as f:
            container_roundtrip(uSwidContainer([component]))
        self.assertIn("CoSWID: 100%", f.getvalue())

        # naive dates are the same instant when loaded back as UTC
        component.evidences[0].date = datetime.datetime(2026, 1, 1, 12, 0, 0)
        with contextlib.redirect_stdout(io.StringIO()) as f:
            container_roundtrip(uSwidContainer([component]))
        self.assertIn("CoSWID: 100%", f.getvalue())
        self.assertNotIn("uSwidEvidence.date", f.getvalue())

    def test_cli_fixup_no_source_dir(self):
        """--fixup works for components with no source directory"""
        with tempfile.TemporaryDirectory() as tmpdir:
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "uswid.cli",
                    "--generate",
                    "--fixup",
                    "--save",
                    os.path.join(tmpdir, "out.cdx.json"),
                ],
                check=True,
                capture_output=True,
            )
            self.assertTrue(os.path.exists(os.path.join(tmpdir, "out.cdx.json")))

    def test_cli_fixup_swid_link(self):
        """--fixup keeps component links that use the swid: prefix"""
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "a.ini"), "w", encoding="utf-8") as f:
                f.write(
                    "[uSWID]\n"
                    "tag-id = 11111111-1111-1111-1111-111111111111\n"
                    "software-name = a\n"
                    "software-version = 1.0\n"
                    "[uSWID-Entity:TagCreator]\n"
                    "name = Test\n"
                    "[uSWID-Link]\n"
                    "rel = component\n"
                    "href = swid:22222222-2222-2222-2222-222222222222\n"
                )
            with open(os.path.join(tmpdir, "b.ini"), "w", encoding="utf-8") as f:
                f.write(
                    "[uSWID]\n"
                    "tag-id = 22222222-2222-2222-2222-222222222222\n"
                    "software-name = b\n"
                    "software-version = 1.0\n"
                    "[uSWID-Entity:TagCreator]\n"
                    "name = Test\n"
                )
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "uswid.cli",
                    "--load",
                    os.path.join(tmpdir, "a.ini"),
                    os.path.join(tmpdir, "b.ini"),
                    "--fixup",
                    "--save",
                    os.path.join(tmpdir, "out.cdx.json"),
                ],
                check=True,
                capture_output=True,
            )
            with open(os.path.join(tmpdir, "out.cdx.json"), "rb") as f:
                blob = f.read()
            self.assertEqual(
                json.loads(blob)["dependencies"],
                [
                    {
                        "ref": "11111111-1111-1111-1111-111111111111",
                        "dependsOn": ["22222222-2222-2222-2222-222222222222"],
                    }
                ],
            )

            # the dependency resolves when imported again
            container = uSwidFormatCycloneDX().load(blob)
            component = container.get_by_id("11111111-1111-1111-1111-111111111111")
            assert component is not None
            self.assertEqual(
                [
                    link.href
                    for link in component.links
                    if link.rel == uSwidLinkRel.COMPONENT
                ],
                ["22222222-2222-2222-2222-222222222222"],
            )

    def test_cli_inifile(self):
        """The deprecated --inifile argument loads the file"""
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, "a.ini"), "w", encoding="utf-8") as f:
                f.write(
                    "[uSWID]\n"
                    "tag-id = 11111111-1111-1111-1111-111111111111\n"
                    "software-name = a\n"
                    "software-version = 1.0\n"
                )
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "uswid.cli",
                    "--inifile",
                    os.path.join(tmpdir, "a.ini"),
                    "--save",
                    os.path.join(tmpdir, "out.cdx.json"),
                ],
                check=True,
                capture_output=True,
            )
            with open(os.path.join(tmpdir, "out.cdx.json"), encoding="utf-8") as f:
                root = json.load(f)
            self.assertEqual(root["components"][0]["name"], "a")

    def test_cli_lzma_error(self):
        """CLI reports invalid LZMA payload cleanly without a traceback"""
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = os.path.join(tmpdir, "bad.uswid")
            payload = lzma.compress(b"\x00" * 16)
            blob = (
                struct.pack("<16sBHIBB", USWID_HEADER_MAGIC, 3, 25, len(payload), 1, 3)
                + payload
            )
            with open(bad_path, "wb") as f:
                f.write(blob)
            res = subprocess.run(
                [sys.executable, "-m", "uswid.cli", "--load", bad_path],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1)
            self.assertEqual(res.stderr, "")
            self.assertTrue(res.stdout.strip())

    def test_vcs_bare_filename(self):
        """VCS queries for a bare filename use the current directory"""
        vcs = uSwidVcs(filepath="README.md")
        self.assertEqual(vcs.dirpath, os.getcwd())
        self.assertEqual(vcs.filepath, os.path.join(os.getcwd(), "README.md"))

    def test_link_constructor_swid_name(self):
        """swid: names are converted to UUIDs in the constructor too"""
        link = uSwidLink(href="swid:foo")
        link2 = uSwidLink()
        link2.href = "swid:foo"
        self.assertEqual(link.href, link2.href)
        self.assertNotEqual(link.href, "swid:foo")

        # the complete name is used, matching the component tag ID
        link_a = uSwidLink(href="swid:vendor:lib-a")
        link_b = uSwidLink(href="swid:vendor:lib-b")
        self.assertNotEqual(link_a.href, link_b.href)
        self.assertEqual(
            link_a.href, f"swid:{uSwidComponent(tag_id='swid:vendor:lib-a').tag_id}"
        )

        # links still resolve to components using the literal tag ID
        component_foo = uSwidComponent(tag_id="foo", software_name="foo")
        component_bar = uSwidComponent(tag_id="bar", software_name="bar")
        component_bar.add_link(uSwidLink(rel=uSwidLinkRel.COMPONENT, href="swid:foo"))
        container = uSwidContainer([component_foo, component_bar])
        root = json.loads(uSwidFormatCycloneDX().save(container))
        self.assertEqual(root["dependencies"][0]["dependsOn"], ["foo"])
        container.depsolve()
        self.assertEqual(component_bar.links[0].component, component_foo)

    def test_purl_multiple_namespace_segments(self):
        """purls can have multiple namespace segments"""
        purl = uSwidPurl("pkg:golang/google.golang.org/genproto/googleapis/api@1.0")
        self.assertEqual(purl.protocol, "golang")
        self.assertEqual(purl.namespace, "google.golang.org/genproto/googleapis")
        self.assertEqual(purl.name, "api")
        self.assertEqual(
            str(purl), "pkg:golang/google.golang.org/genproto/googleapis/api@1.0"
        )

    def test_problem_repr(self):
        """uSwidProblem repr is balanced"""
        self.assertEqual(
            repr(uSwidProblem("all", "foo", since="0.4.7")),
            'uSwidProblem(kind=all, description="foo", since="0.4.7")',
        )

    def test_fix_appstream_id(self):
        """AppStream IDs are suggested as reverse-DNS names"""
        self.assertEqual(_fix_appstream_id("https://www.intel.com"), "com.intel")
        self.assertEqual(_fix_appstream_id("https://example.org/foo"), "org.example")

    def test_component_merge_cpe_activation_status(self):
        """Merging copies the CPE and activation status"""
        component = uSwidComponent(tag_id="foo")
        component_new = uSwidComponent(tag_id="foo")
        component_new.cpe = "cpe:2.3:a:example:foo:1.0:*:*:*:*:*:*:*"
        component_new.activation_status = "DO NOT SHIP"
        component.merge(component_new)
        self.assertEqual(component.cpe, "cpe:2.3:a:example:foo:1.0:*:*:*:*:*:*:*")
        self.assertEqual(component.activation_status, "DO NOT SHIP")

    def test_component_merge_type_lang(self):
        """Merging does not reset the type and language to the defaults"""
        component = uSwidComponent(tag_id="foo")
        component.type = uSwidComponentType.APPLICATION
        component.lang = "de-DE"
        component.merge(uSwidComponent(tag_id="foo"))
        self.assertEqual(component.type, uSwidComponentType.APPLICATION)
        self.assertEqual(component.lang, "de-DE")

        # the defaults are still used when exporting
        component2 = uSwidComponent(tag_id="foo", software_version="1.2.3")
        self.assertIsNone(component2.type)
        self.assertIsNone(component2.lang)
        root = json.loads(uSwidFormatCycloneDX().save(uSwidContainer([component2])))
        self.assertEqual(root["components"][0]["type"], "firmware")

        # coSWID omits the media for firmware, so load it as the default
        component2.add_entity(
            uSwidEntity(name="test", roles=[uSwidEntityRole.TAG_CREATOR])
        )
        blob = uSwidFormatCoswid().save(uSwidContainer([component2]))
        component3 = uSwidFormatCoswid().load(blob)[0]
        self.assertEqual(component3.type, uSwidComponentType.FIRMWARE)

        # an unset type is not reported as a roundtrip failure
        with contextlib.redirect_stdout(io.StringIO()) as f:
            container_roundtrip(uSwidContainer([component2]))
        self.assertNotIn("uSwidComponent.type", f.getvalue())

    def test_inf_load_license_whitespace(self):
        """INF license IDs have trailing whitespace removed"""
        fmt = uSwidFormatInf()
        fmt.load(
            b"## @file\n"
            b"#  Foo\n"
            b"#  SPDX-License-Identifier: BSD-2-Clause-Patent  \n"
            b"##\n"
            b"[Defines]\n"
            b"  BASE_NAME = Foo\n"
            b"  VERSION_STRING = 1.0\n",
            path="Foo.inf",
        )
        self.assertEqual(fmt._spdx_ids, ["BSD-2-Clause-Patent"])


if __name__ == "__main__":
    unittest.main()
