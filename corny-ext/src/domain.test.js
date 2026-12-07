import test from "node:test";
import assert from "node:assert/strict";
import { siteDomain } from "./domain.js";

const cases = [
  ["https://login.example.com/path?x=1", "example.com"],
  ["https://www.example.com", "example.com"],
  ["https://a.b.example.co.uk", "example.co.uk"],
  ["https://alice.github.io", "alice.github.io"],
  ["https://bob.github.io", "bob.github.io"],
  ["https://WWW.Example.COM.", "example.com"],
  ["https://exarnple.com", "exarnple.com"],       // faux site : domaine différent
  ["http://localhost:8000/test.html", "localhost"],
  ["https://127.0.0.1", "127.0.0.1"],
  ["http://example.com", null],                   // pas de http hors localhost
  ["file:///etc/passwd", null],
  ["pas une url", null],
];

for (const [url, expected] of cases) {
  test(url, () => assert.equal(siteDomain(url), expected));
}