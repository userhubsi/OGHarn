#-------------------------------------------------- 
# Ghidra
#-------------------------------------------------- 
FROM blacktop/ghidra:11 as Ghidra

# --- Install GHydraMCP ---
ADD https://github.com/starsong-consulting/GhydraMCP/releases/download/v2.1.0/GhydraMCP-v2.1.0-20251114-121920.zip \
    /tmp/GhydraMCP/GhydraMCP.zip

RUN apt update && apt install -y unzip

RUN unzip /tmp/GhydraMCP/GhydraMCP.zip -d /tmp/GhydraMCP \
    && mv /tmp/GhydraMCP/GhydraMCP /ghidra/Ghidra/Features/GhydraMCP \
    && rm -rf /tmp/GhydraMCP

WORKDIR /ghidra/Ghidra/Features/GhydraMCP
# Fix Manifest, enables loading the module
RUN echo "MODULE.NAME=GhydraMCP" > Module.manifest \
    && echo "ID=GhydraMCP" >> Module.manifest \
    && echo "MODULE.TYPE=Plugin" >> Module.manifest \
    && echo "description=A multi-headed REST interface for Ghidra" >> Module.manifest \
    && echo "Bundle-SymbolicName=GhydraMCP" >> Module.manifest
#-------------------------------------------------- 
# OGHarn
#-------------------------------------------------- 

FROM ubuntu:24.04
WORKDIR /
ENV DEBIAN_FRONTEND=noninteractive

# Install dependencies
RUN apt-get update \
    && apt-get install -y openjdk-21-jdk \
    && apt-get install -y sudo \
    && apt-get install -y build-essential \
    && apt-get install -y clang \
    && apt-get install -y vim \
    && apt-get install -y wget \
    && apt-get install -y git \
    && apt install python3.12-dev python3.12-venv python3-pip -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Copy the ghidra installation from the blacktop image
COPY --from=Ghidra /ghidra /ghidra
COPY --from=Ghidra /entrypoint.sh /entrypoint.sh
ENV GHIDRA_INSTALL_DIR=/ghidra

# Install cmake (ARM or x86)
RUN ARCH=$(uname -m) \
    && if [ "$ARCH" = "aarch64" ]; then \
         CMAKE_ARCH="linux-aarch64"; \
       else \
         CMAKE_ARCH="linux-x86_64"; \
       fi \
    && echo "Downloading CMake for architecture: $CMAKE_ARCH" \
    && wget "https://github.com/Kitware/CMake/releases/download/v3.31.6/cmake-3.31.6-${CMAKE_ARCH}.tar.gz" \
    && (apt-get remove -y cmake || true) \
    && tar xz -f "cmake-3.31.6-${CMAKE_ARCH}.tar.gz" -C /opt \
    && ln -s "/opt/cmake-3.31.6-${CMAKE_ARCH}/bin/cmake" /usr/local/bin/cmake \
    && ln -s "/opt/cmake-3.31.6-${CMAKE_ARCH}/bin/cmake" /usr/bin/cmake \
    && rm "cmake-3.31.6-${CMAKE_ARCH}.tar.gz"

# Copy the directory
COPY ../.. /OGHarn

# set up AFLplusplus
RUN git clone https://github.com/AFLplusplus/AFLplusplus /AFLplusplus
WORKDIR /AFLplusplus
RUN make all -j $(nproc)
RUN make install

RUN ls /AFLplusplus

WORKDIR /OGHarn

# Allow pip to modify system packages
ENV PIP_BREAK_SYSTEM_PACKAGES=1

# Install pthon dependecies globally
RUN pip3 install -r requirements.txt

# Add ghidra-bridge globally
ADD https://github.com/starsong-consulting/GhydraMCP/releases/download/v2.1.0/bridge_mcp_hydra.py \
    /usr/local/lib/python3.12/dist-packages/bridge_mcp_hydra.py
RUN chmod 644 /usr/local/lib/python3.12/dist-packages/bridge_mcp_hydra.py

ENTRYPOINT ["/entrypoint.sh"]
CMD ["client"]