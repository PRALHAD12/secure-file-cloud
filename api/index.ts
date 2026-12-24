import { createApp, type CreatedApp } from "../server/app.js";

let cachedApp: Promise<CreatedApp> | null = null;

function getApp(): Promise<CreatedApp> {
  if (!cachedApp) {
    cachedApp = createApp().catch((err) => {
      cachedApp = null;
      throw err;
    });
  }
  return cachedApp;
}

export default {
  async fetch(request: Request): Promise<Response> {
    const { app } = await getApp();
    return app.fetch(request);
  },
};
