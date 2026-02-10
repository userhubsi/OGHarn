FROM ubuntu:24.04
WORKDIR /
ENV DEBIAN_FRONTEND=noninteractive

# Install dependencies
RUN apt-get update \
    && apt-get install -y sudo \
    && apt-get install -y vim \
    && apt-get install -y wget \
    && apt-get install -y git \
    && sudo apt install python3.12-dev python3.12-venv python3-pip -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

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
# ADD https://github.com/bethington/ghidra-mcp/releases/download/v2.0.0/bridge_mcp_ghidra.py \
#     /usr/local/lib/python3.12/dist-packages/bridge_mcp_ghidra.py
RUN chmod 644 /usr/local/lib/python3.12/dist-packages/bridge_mcp_hydra.py