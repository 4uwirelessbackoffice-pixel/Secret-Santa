# Office Secret Santa: setup
1. Install Node.js, open a terminal in this folder and run:
   npm install
   npx netlify-cli login
   npx netlify-cli init
2. Deploy: npx netlify-cli deploy --prod
   Drag-and-drop upload will NOT work because it skips the backend.
3. Open the site > Admin login > upload the file > Draw names. Then share the link.
The admin password is set in netlify/functions/api.mjs. Keep this folder private.
