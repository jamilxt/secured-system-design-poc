# HARDENED MULTI-STAGE DOCKERFILE (Commit 2)
# Why:
# - Multi-stage build keeps compilers/Maven/source out of the production image (smaller attack surface)
# - Runs on JRE-only Alpine image instead of full JDK
# - Runs as dedicated non-root user (prevents container breakout -> root escalation)

FROM maven:3.9-eclipse-temurin-25-alpine AS build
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

# Prefer Post-Quantum Hybrid TLS 1.3 key exchange (X25519MLKEM768) for outbound JVM TLS calls
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-Djava.security.egd=file:/dev/./urandom", "-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1", "-jar", "app.jar"]
