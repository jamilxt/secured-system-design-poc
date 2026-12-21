# INTENTIONALLY INSECURE DOCKERFILE (Commit 1 Baseline)
# - Runs as root
# - Ships full JDK in runtime image
FROM eclipse-temurin:25-jdk
WORKDIR /app
COPY target/*.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
