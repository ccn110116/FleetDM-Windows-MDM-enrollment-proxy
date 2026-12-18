import { existsSync } from "node:fs";
import { extname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export async function resolve(specifier, context, nextResolve) {
  if (specifier.startsWith(".") && context.parentURL?.startsWith("file:")) {
    const path = fileURLToPath(new URL(specifier, context.parentURL));
    if (!extname(path) && existsSync(`${path}.ts`)) {
      return nextResolve(pathToFileURL(`${path}.ts`).href, context);
    }
  }
  return nextResolve(specifier, context);
}
