### The gateway's keys come from the SDK

The plugin names no `x-w17-*` metadata key of its own: it reads the ones it
needs through the SDK's constants and readers (`principal`), so the key names
stay a wire detail of the SDK.
