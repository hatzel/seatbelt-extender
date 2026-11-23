import { mkdir, symlink } from "node:fs/promises"
import path from "node:path"

const build = path.resolve(process.cwd(), "../target/plugin-build")
const destination = path.join(build, "node_modules")
await mkdir(build, { recursive: true })
try {
  await symlink(path.resolve(process.cwd(), "node_modules"), destination, "dir")
} catch (error) {
  if (error.code !== "EEXIST") throw error
}
