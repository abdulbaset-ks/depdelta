package lockfile

// Tool names the program that manages a lockfile. Fix suggestions use it
// to give the command that applies a fix.
type Tool string

const (
	ToolNpm       Tool = "npm"
	ToolYarn      Tool = "yarn"       // Yarn 1 (classic)
	ToolYarnBerry Tool = "yarn-berry" // Yarn 2 and newer
	ToolPnpm      Tool = "pnpm"
	ToolPip       Tool = "pip"
	ToolPipenv    Tool = "pipenv"
	ToolPoetry    Tool = "poetry"
	ToolUv        Tool = "uv"
	ToolGo        Tool = "go"
	ToolCargo     Tool = "cargo"
	ToolBun       Tool = "bun"
	ToolBundler   Tool = "bundler"
	ToolComposer  Tool = "composer"
	ToolNuGet     Tool = "dotnet"
	ToolGradle    Tool = "gradle"
)

// toolFor returns the tool for a format. Yarn needs the file contents:
// both major versions write yarn.lock, but their commands differ.
func toolFor(f Format, data []byte) Tool {
	switch f {
	case FormatNpm:
		return ToolNpm
	case FormatYarn:
		if isYarnBerry(data) {
			return ToolYarnBerry
		}
		return ToolYarn
	case FormatPnpm:
		return ToolPnpm
	case FormatRequirements:
		return ToolPip
	case FormatPipfile:
		return ToolPipenv
	case FormatPoetry:
		return ToolPoetry
	case FormatUv:
		return ToolUv
	case FormatGoMod:
		return ToolGo
	case FormatCargo:
		return ToolCargo
	case FormatBun:
		return ToolBun
	case FormatGemfile:
		return ToolBundler
	case FormatComposer:
		return ToolComposer
	case FormatNuGet:
		return ToolNuGet
	case FormatGradle:
		return ToolGradle
	}
	return ""
}

// markTransitive sets Transitive on every package whose name is not in
// direct. Callers pass a nil set when the lockfile does not record the
// project's own dependencies, and then nothing is marked.
func markTransitive(pkgs []Package, direct map[string]bool) {
	if direct == nil {
		return
	}
	for i := range pkgs {
		p := pkgs[i]
		pkgs[i].Transitive = !direct[p.Name] && !direct[p.Name+"@"+p.Version]
	}
}
