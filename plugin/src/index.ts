import { Plugin } from "@opencode/plugin"
import { ShellContainment } from "./containment.js"

export default Plugin.define({
  id: "seatbelt-extender.shell-spike",
  async setup(ctx) {
    const location = ctx.location
    const rawOptions = { ...ctx.options }
    let active: ShellContainment | undefined
    let initializing: Promise<ShellContainment> | undefined

    const initialize = async (): Promise<ShellContainment> => {
      if (active !== undefined) return active
      if (initializing !== undefined) return initializing
      const flight = ShellContainment.create(location, rawOptions)
      initializing = flight
      try {
        active = await flight
        return active
      } finally {
        if (initializing === flight) initializing = undefined
      }
    }

    // Install first: every error after this point rejects create.before rather than falling back to the real shell.
    const registration = await ctx.shell.hook("create.before", async (event) => {
      const containment = await initialize()
      await containment.beforeShell(event)
    })

    return async () => {
      await registration.dispose()
    }
  },
})
