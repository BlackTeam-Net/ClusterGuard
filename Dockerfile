FROM eclipse-temurin:25-jdk AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY build.sh ./
COPY src ./src
RUN sh build.sh

FROM eclipse-temurin:25-jre
WORKDIR /app
COPY --from=build /src/build/clusterguard.jar /app/clusterguard.jar
COPY skills /app/skills
COPY LICENSES /app/LICENSES
USER 10001:10001
ENTRYPOINT ["java", "-jar", "/app/clusterguard.jar"]
