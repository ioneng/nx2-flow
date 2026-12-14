# OOT HOME launch diagnostic (0.7.5)

Base: upstream v0.7.5 (`4f3d37cf212e6bad3ba1de55bf58d4ec895c7c15`).

Port the OOT/Star Fox 16 MiB system-resource diagnostic and manual HOME launch path from `37b1603d7c1193c5ed526f698ba778f1374a752f`. No Direct loader changes. Use the previously tested V8 stand-in from `ceadb4f42f7e13e889473fb1fa93be3c3af7040a`; do not replace it with the stock release module. Keep the existing kaiHEN installation. This workflow builds the menu only. The new menu has not yet been tested on hardware.
