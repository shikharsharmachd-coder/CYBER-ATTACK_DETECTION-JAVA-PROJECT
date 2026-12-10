# Used by Render to run CyberGuard online.
FROM eclipse-temurin:17-jdk
WORKDIR /app
COPY lib lib
COPY src src
COPY web web
RUN mkdir -p out && javac -d out -cp "lib/*" src/*.java
CMD ["java", "-cp", "out:lib/*", "Server"]
