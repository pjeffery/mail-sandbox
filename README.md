# Mail Sandbox

A full-stack email testing application for development teams. Capture test messages over SMTP, inspect messages in a web interface and integrate applications through REST APIs.

## Architecture

React and TypeScript frontend, Fastify API, Node.js SMTP service and PostgreSQL persistence. Includes mailbox administration, access controls and message retention.

## Local development

Requires Node.js 24 and a dedicated PostgreSQL database. Copy .env.example to .env and configure DATABASE_URL for your local database. Run npm ci, npm run db:migrate and npm run dev. The default HTTP and SMTP ports are 8080 and 2525.

Run npm run build to compile the application. Integration tests require a separate disposable test database (see .env.example).

## Engineering approach

AI-assisted development combines explicit requirements, human review, automated regression tests and production verification. This portfolio snapshot excludes internal deployment workflows and operational documentation.

## Licence

All rights reserved. See [LICENSE](LICENSE) for details.
