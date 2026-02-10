from blacktop/ghidra:11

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