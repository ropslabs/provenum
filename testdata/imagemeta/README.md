# Versions declared by official images

`official-images.tsv` lists the version variables (`ENV`) and OCI version labels of the official
Docker images that Provenum reads (ROADMAP M4 step 2.6, `model.ImageVersionEnv`), one row per
distinct value: image, the directory of its Dockerfile, `env` or `label`, key, value.

Source, fetched 2026-12-16: the library files of
<https://github.com/docker-library/official-images/tree/master/library> (`php`, `node`,
`eclipse-temurin`, `openjdk`, `amazoncorretto`, `python`, `tomcat`, `nginx`, `postgres`, `mariadb`,
`mysql`, `redis`, `httpd`), and for each entry the Dockerfile at its `GitRepo`, `GitCommit` and
`Directory`. A value set from an `ARG` (`ENV MARIADB_VERSION $MARIADB_VERSION`) is the ARG's
default.

What the Dockerfiles show:

| Image | Variable | Values (examples) |
|---|---|---|
| php | `PHP_VERSION` | `8.3.37`, `8.4.29RC1` |
| node | `NODE_VERSION` | `24.24.0`, `27.0.0-alpha.0.3.0` |
| eclipse-temurin (and tomcat, built on it) | `JAVA_VERSION` | `jdk-21.0.13.1+2`, `jdk8u514-b01` |
| openjdk (early access only) | `JAVA_VERSION` | `28-ea+28` |
| python | `PYTHON_VERSION` | `3.13.18`, `3.16.0a3` |
| tomcat | `TOMCAT_VERSION` | `10.1.63` |
| nginx | `NGINX_VERSION` | `1.30.9` (the package version adds `PKG_RELEASE`) |
| postgres | `PG_VERSION` | `17.10-1.pgdg12+1` (Debian), `17.10` (Alpine) |
| mariadb | `MARIADB_VERSION` | `1:11.4.14+maria~ubu2404` (Ubuntu), `11.4.14` (UBI); label `org.opencontainers.image.version` `11.4.14`, title `MariaDB Database` |
| mysql | `MYSQL_VERSION` | `8.4.13.1-1.el9` |
| redis | `REDIS_VERSION` | `8.2.13` |
| httpd | `HTTPD_VERSION` | `2.4.72` |

`amazoncorretto` declares no version variable (only an `ARG`), so its Java version is not known.
`ubuntu` sets the label `org.opencontainers.image.version` (`24.04`) without a title or reference
name, and every image built on it inherits it (`testdata/docker/image_ubuntu_24.04.json`).
