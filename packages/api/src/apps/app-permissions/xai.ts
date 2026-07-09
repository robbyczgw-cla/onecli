import type { AppPermissionDefinition } from "./types";

export const xaiPermissions: AppPermissionDefinition = {
  provider: "xai",
  groups: [
    {
      category: "read",
      tools: [
        {
          id: "list_models",
          name: "List models",
          description: "List available xAI models",
          hostPattern: "api.x.ai",
          pathPattern: "/v1/models",
          method: "GET",
        },
        {
          id: "get_model",
          name: "Get model",
          description: "Retrieve an xAI model",
          hostPattern: "api.x.ai",
          pathPattern: "/v1/models/*",
          method: "GET",
        },
      ],
    },
    {
      category: "write",
      tools: [
        {
          id: "chat_completions",
          name: "Chat completions",
          description: "Create Grok chat completions",
          hostPattern: "api.x.ai",
          pathPattern: "/v1/chat/completions",
          method: "POST",
        },
        {
          id: "responses",
          name: "Responses",
          description: "Create xAI responses",
          hostPattern: "api.x.ai",
          pathPattern: "/v1/responses",
          method: "POST",
        },
      ],
      wildcard: {
        id: "xai_api_write",
        name: "Other xAI API calls",
        description: "Call other xAI API endpoints",
        hostPattern: "api.x.ai",
        pathPattern: "/v1/*",
        methods: ["POST", "PUT", "PATCH", "DELETE"],
      },
    },
  ],
};
