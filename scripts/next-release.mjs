// Works out the release HEAD's commits call for, and writes its notes to notes.md. It gives the
// version to the workflow, or nothing if there is no release to make. semantic-release only runs
// dry, against the local clone, so no npm package is ever given a token.
import { execFileSync } from "node:child_process";
import { appendFileSync, writeFileSync } from "node:fs";
import semanticRelease from "semantic-release";

const preset = "conventionalcommits";
// The notes' links would otherwise point into the local clone.
const url = "https://github.com/krino-sec/dependency-scanner";
const presetConfig = {
  commitUrlFormat: `${url}/commit/{{hash}}`,
  compareUrlFormat: `${url}/compare/{{previousTag}}...{{currentTag}}`,
  issueUrlFormat: `${url}/issues/{{id}}`,
};
const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();

async function next() {
  // A tag HEAD doesn't reach means a newer run has already released these commits.
  if (git("tag", "--no-merged", "HEAD")) return null;
  const result = await semanticRelease({
    branches: ["main"],
    repositoryUrl: `file://${process.cwd()}`,
    dryRun: true,
    plugins: [
      ["@semantic-release/commit-analyzer", { preset }],
      ["@semantic-release/release-notes-generator", { preset, presetConfig }],
    ],
  });
  return result ? result.nextRelease : null;
}

const release = await next();
writeFileSync("notes.md", release?.notes ?? "");
const output = `version=${release?.version ?? ""}\n`;
if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, output);
console.log(output);
