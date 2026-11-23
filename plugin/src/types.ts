export interface ShellCreateBefore {
  command: string
  cwd: string
  timeout: number
  shell: string
  env: Record<string, string | undefined>
}

export interface PluginLocation {
  readonly directory: string
  readonly project: {
    readonly canonical: string
  }
}
