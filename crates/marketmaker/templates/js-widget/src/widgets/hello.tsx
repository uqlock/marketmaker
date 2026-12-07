// A static widget: `devkit build` compiles it to widgets/hello.json, the file the
// manifest names. Widgets that use state or handlers need the plugin's logic.

import { Stack, Text, widget } from "@uqlock/widgets";

export const hello = widget(
  { id: "hello", title: "Hello", placements: { "sidebar.top": { sizes: ["s"] } } },
  () => (
    <Stack>
      <Text tone="accent">Hello</Text>
    </Stack>
  ),
);
