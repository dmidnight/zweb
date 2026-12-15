# Optional local Ollama model

Run Ollama separately with a model already installed on the same machine. Use a local model and synthetic data. A local endpoint alone cannot guarantee that a provider runs offline. The API and worker each read their own environment. Both default to disabled.

From the repository root, replace the example tag with your installed model and start the console.

```sh
OLLAMA_MODEL=qwen3:8b bun run start
```

In the process editor, open **Ask local model for an edit** and describe a change. Only the current compiled definition and instructions go into the prompt. The service validates the resulting definition and checks its process ID. Inspect the diff and rationale before you apply a suggestion. Applying a change only edits the draft. Saving, reviewing and publishing still require the normal process.

For live signed mission execution see the [worker guide](WORKERS.md).
