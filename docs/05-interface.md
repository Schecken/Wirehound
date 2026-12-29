# From world map to packet

Use [the dashboard guide](dashboard.md) for step-by-step instructions. The map uses local assets. A country describes a network endpoint, never a device’s physical location.

| Open | What to look for |
|---|---|
| Overview | Select a country on the map or in the keyboard-accessible list. Check the country filter in **Flows**. |
| Usage | Pick a device and time range. Check how many bytes have a known app or website. |
| Flows | Review endpoints, direction, protocol, time, and volume. Remove the country filter to see other destinations. |
| Investigate | Trace a device, website, or peer. Packet details require retained capture data and inspection access. |
| Alerts | Open the evidence first. Acknowledge one occurrence, or hide eligible repeats and review them in History. |
| Settings | Check the data source, permissions, storage, and capture health before drawing conclusions. |

![Global map with country buttons for China, Hong Kong, and Australia, plus Unlocated](showcase/guide/map.png)

**Empty map?** Choose **Unlocated**. In the [first demo](quickstart.md#first-run), all 5,500 bytes initially lack country evidence. Adding labels changes where the bytes appear without increasing the total.

A flow summary cannot recreate a packet. Missing or expired frames can leave useful timestamps, endpoints, and alert evidence. See [recording storage](03-data.md#recording-storage).
