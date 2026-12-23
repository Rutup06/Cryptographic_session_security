import { createApp } from './app.js';

const { app, config } = createApp();

app.listen(config.port, () => {
  console.log(`Secure Auth Pipeline listening on http://localhost:${config.port}`);
  console.log('Seed users: alice / AliceStrongPassword!2026 (user), bob / BobAdminPassword!2026 (admin)');
});
