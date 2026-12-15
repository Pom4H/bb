import {
  definePluginApp,
  type ExperimentalCodeFenceRendererProps,
} from "@get-bb/plugin-sdk/app";
import { CardFence } from "./view.js";
import "./app.css";

export default definePluginApp((app) => {
  app.slots.experimental_codeFenceRenderer({
    id: "generative-ui",
    languages: ["bb-ui"],
    component: (props: ExperimentalCodeFenceRendererProps) => (
      <CardFence {...props} />
    ),
  });
});
