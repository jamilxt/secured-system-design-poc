# HARDENED MULTI-STAGE DOCKERFILE (Commit 2)
# Why:
# - Multi-stage build keeps compilers/Maven/source out of the production image (smaller attack surface)
# - Runs on JRE-only Alpine image instead of full JDK
# - Runs as dedicated non-root user (a break-in does not start with root rights)

FROM maven:3.9-eclipse-temurin-25-alpine AS build
WORKDIR /workspace
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B package -DskipTests

FROM eclipse-temurin:25-jre-alpine
# Take the latest Alpine security fixes, because the base image can lag behind them
RUN apk upgrade --no-cache
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
WORKDIR /app
COPY --from=build --chown=appuser:appgroup /workspace/target/*.jar app.jar

USER appuser
EXPOSE 8080

# HTTPS, with hybrid post-quantum key exchange (X25519MLKEM768), ends at Nginx
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-jar", "app.jar"]
