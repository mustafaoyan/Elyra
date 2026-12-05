# Elyra AI runtime bridge

This package is the stable entry point for the AI product area.

During the repository migration, the production implementation remains under
`elyra-engine/src/elyra/ai/` so existing Linux and Windows packages continue
to work. New AI-facing code should target this namespace first. The
implementation will move here after the compatibility tests and packaging
updates are complete.
