# VISHAP container: Joern 4.0.612, Python environment with the review UI, and the project.
# Step-by-step instructions: README.md, "Option B: Docker".
FROM eclipse-temurin:21-jdk-noble

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv curl unzip ca-certificates procps clang \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /vishap
COPY scripts/setup.sh scripts/_joern_env.sh scripts/
COPY requirements.txt requirements-optional.txt ./
RUN scripts/setup.sh --with-optional

COPY . .
ENV JOERN_HOME=/vishap/tools/joern-cli \
    JOERN_XMX=8g
EXPOSE 8501
CMD ["scripts/selftest.sh"]
