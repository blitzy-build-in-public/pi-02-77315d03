Excerpt: repository=team-alpha/service-one path=docs/handbook.md revision=a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4

## Order intake

Orders arrive on the `orders` queue and are written to the `orders` database.
Runtime settings live in `config/app.yaml`; `SMTP_HOST` comes from the environment.
