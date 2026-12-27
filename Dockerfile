# HARDENED MULTI-STAGE DOCKERFILE (Commit 2)
# Why:
# - Multi-stage build keeps compilers/Maven/source out of the production image (smaller attack surface)
# - Runs on JRE-only Alpine image instead of full JDK
# - Runs as dedicated non-root user (prevents container breakout -> root escalation)

FROM maven:3.10.2-eclipse-temurin-27-alpine AS build
WORKDIR /workspace
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B package -DskipTests

FROM eclipse-temurin:25-jre-alpine
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
WORKDIR /app
COPY --from=build --chown=appuser:appgroup /workspace/target/*.jar app.jar

USER appuser
EXPOSE 8080

# Hybrid PQC TLS (X25519MLKEM768) is terminated at Nginx: JDK 25's TLS stack does not support that group yet
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-Djava.security.egd=file:/dev/./urandom", "-jar", "app.jar"]
