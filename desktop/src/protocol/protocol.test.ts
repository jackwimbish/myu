import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { parseHandle } from "./handles";
import { evaluateACL } from "./acl";
import type { ACLRule, FolderDefault, ScopedGrant, Visitor } from "./types";

const vectorsDir = path.resolve(import.meta.dirname, "../../../spec/test-vectors");

describe("myu golden vectors (TypeScript)", () => {
  it("matches every case in spec/test-vectors/handles.json", () => {
    const raw = JSON.parse(fs.readFileSync(path.join(vectorsDir, "handles.json"), "utf8"));
    for (const tc of raw.cases) {
      if (tc.valid) {
        const got = parseHandle(tc.input, tc.allowLocalHTTP);
        expect(got.normalized, tc.name).toBe(tc.normalized);
        expect(got.kind, tc.name).toBe(tc.kind);
        expect(got.host, tc.name).toBe(tc.host);
        expect(got.user, tc.name).toBe(tc.user);
        expect(got.manifestUrl, tc.name).toBe(tc.manifestUrl);
      } else {
        expect(() => parseHandle(tc.input, tc.allowLocalHTTP), tc.name).toThrow();
      }
    }
  });

  it("matches every case in spec/test-vectors/acl.json", () => {
    const raw = JSON.parse(fs.readFileSync(path.join(vectorsDir, "acl.json"), "utf8"));
    const now = new Date(raw.now);
    const defaults: FolderDefault[] = raw.folderDefaults;
    const grants: ScopedGrant[] = raw.grants;
    const aclByPath = new Map<string, ACLRule>();
    for (const r of raw.pathACLs as ACLRule[]) {
      if (r.path) aclByPath.set(r.path, r);
    }

    for (const tc of raw.cases as Array<{ name: string; visitor: Visitor; path: string; allow: boolean }>) {
      const got = evaluateACL(tc.path, aclByPath.get(tc.path), defaults, grants, tc.visitor, now);
      expect(got, tc.name).toBe(tc.allow);
    }
  });
});
