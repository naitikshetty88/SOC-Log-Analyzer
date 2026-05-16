# Ollama Setup

Ollama is optional. The app can run with only the rule-based summary.

## Pull Model

```bash
ollama pull llama3.2:3b
```

## Test Model

```bash
ollama run llama3.2:3b
```

## App Settings

```text
Model: llama3.2:3b
Ollama API URL: http://localhost:11434/api/generate
```

## Notes

Local Ollama usage does not charge per token. It uses your local CPU/RAM/GPU.
