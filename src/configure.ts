/**
 * `ream configure @c9up/sigil` — wire password hashing in one command.
 *
 * The provider alone is not enough: it reads `config/hash.ts`, and a package
 * registered without one falls back to a default that is rarely the one an
 * application wants. Writing both together is what makes `ream add` mean
 * installed AND working.
 */

import { stubsRoot } from "./stubs.js";

interface Codemods {
	addProvider(importPath: string): Promise<void>;
	addEnvVars(vars: Record<string, string>): Promise<void>;
	writeFile(
		filePath: string,
		content: string,
		options?: { force?: boolean },
	): Promise<void>;
	makeUsingStub(
		stubsRoot: string,
		stubPath: string,
		state?: Record<string, string | number | boolean>,
		options?: { force?: boolean },
	): Promise<{ path: string; contents: string; status?: string }>;
}

export async function configure(codemods: Codemods): Promise<void> {
	await codemods.addProvider("@c9up/sigil/provider");
	const config = await codemods.makeUsingStub(stubsRoot, "config/hash.stub");
	// A config that was already there reads its own variables. A ream that gives
	// no status is older than the field.
	if (config.status === "skipped") return;

	// The generated config reads these, so they are declared here. Writing the
	// file without them leaves an application whose config asks the environment
	// for something nothing ever put there.
	await codemods.addEnvVars({
		HASH_DRIVER: "argon2",
	});
}
