import cic.cs.unb.ca.jnetpcap.*;
import org.jnetpcap.PcapClosedException;

import java.io.*;
import java.lang.reflect.Field;
import java.nio.file.*;
import java.util.*;

/** Keeps the pinned CICFlowMeter generator open across capture-file boundaries. */
public final class CicStateful {
    private static final long MAX_AGE = 120_000_000L;
    private static final long ACTIVITY_GAP = 5_000_000L;
    private static final int CHECKPOINT_FORMAT = 1;
    private static final int MAX_PENDING_PACKETS = 500_000;

    private final FlowGenerator generator = new FlowGenerator(true, MAX_AGE, ACTIVITY_GAP);
    private final Map<String, BasicFlow> active;
    private final Map<BasicFlow, Pending> pending = new IdentityHashMap<>();
    private final PrintWriter csv;
    private final IdGenerator ids = new IdGenerator();
    private int bufferedPackets;

    private static final class Pending {
        final List<BasicPacketInfo> packets = new ArrayList<>();
        final Set<String> captures = new LinkedHashSet<>();
    }

    @SuppressWarnings("unchecked")
    private CicStateful(PrintWriter csv) throws ReflectiveOperationException {
        this.csv = csv;
        Field field = FlowGenerator.class.getDeclaredField("currentFlows");
        field.setAccessible(true);
        active = (Map<String, BasicFlow>) field.get(generator);
        generator.addFlowListener(this::emit);
    }

    private void emit(BasicFlow flow) {
        Pending trace = pending.get(flow);
        if (flow.packetCount() > 1 && trace != null) {
            csv.println(flow.dumpFlowBasedFeaturesEx() + "," + flow.getFlowStartTime()
                        + "," + String.join("|", trace.captures));
        }
    }

    private void add(BasicPacketInfo packet, String capture) throws IOException {
        String forward = packet.fwdFlowId();
        String backward = packet.bwdFlowId();
        BasicFlow before = active.getOrDefault(forward, active.get(backward));
        if (before != null && packet.getTimeStamp() - before.getFlowStartTime() <= MAX_AGE) {
            pending.get(before).captures.add(capture);
        }
        generator.addPacket(packet);
        BasicFlow after = active.getOrDefault(forward, active.get(backward));
        if (before != null && before != after) {
            bufferedPackets -= pending.remove(before).packets.size();
        }
        if (after != null) {
            Pending trace = pending.computeIfAbsent(after, ignored -> new Pending());
            trace.packets.add(packet);
            trace.captures.add(capture);
            if (++bufferedPackets > MAX_PENDING_PACKETS) {
                throw new IOException("Active CICFlowMeter packet budget exceeded");
            }
        }
    }

    private void extract(Path file) throws IOException {
        String name = file.getFileName().toString();
        if (!name.matches("[0-9]{19}-[a-f0-9]{12}\\.pcap")) {
            throw new IOException("Invalid sensor capture name");
        }
        PacketReader reader = new PacketReader(file.toString(), true, false);
        // The pinned reader has no public close method and keeps the handle at EOF.
        try {
            while (true) {
                BasicPacketInfo packet = reader.nextPacket();
                if (packet != null) {
                    add(packet, name);
                }
            }
        } catch (PcapClosedException done) {
            // EOF is a file boundary. The generator still owns its active flows.
        }
    }

    private void expire(long watermark) {
        Iterator<BasicFlow> it = active.values().iterator();
        while (it.hasNext()) {
            BasicFlow flow = it.next();
            if (watermark - flow.getFlowStartTime() > MAX_AGE) {
                emit(flow);
                bufferedPackets -= pending.remove(flow).packets.size();
                it.remove();
            }
        }
    }

    private void restore(Path checkpoint) throws IOException {
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(checkpoint)))) {
            if (in.readInt() != CHECKPOINT_FORMAT) {
                throw new IOException("Unsupported active-flow checkpoint");
            }
            int count = in.readInt();
            if (count < 0 || count > MAX_PENDING_PACKETS) {
                throw new IOException("Invalid active-flow count");
            }
            for (int i = 0; i < count; i++) {
                String key = in.readUTF();
                byte[] src = in.readNBytes(4);
                byte[] dst = in.readNBytes(4);
                int srcPort = in.readUnsignedShort();
                int dstPort = in.readUnsignedShort();
                int files = in.readInt();
                int packets = in.readInt();
                if (files < 1 || files > packets || packets < 1 || packets > MAX_PENDING_PACKETS - bufferedPackets) {
                    throw new IOException("Invalid checkpoint size");
                }
                Pending trace = new Pending();
                for (int f = 0; f < files; f++) {
                    trace.captures.add(in.readUTF());
                }
                BasicPacketInfo first = readPacket(in);
                // A timeout can start a new flow with the direction of its predecessor.
                BasicFlow flow = new BasicFlow(true, first, src, dst, srcPort, dstPort, ACTIVITY_GAP);
                active.put(key, flow);
                trace.packets.add(first);
                for (int p = 1; p < packets; p++) {
                    BasicPacketInfo packet = readPacket(in);
                    generator.addPacket(packet);
                    if (active.get(key) != flow) {
                        throw new IOException("Checkpoint unexpectedly finalized a flow");
                    }
                    trace.packets.add(packet);
                }
                pending.put(flow, trace);
                bufferedPackets += packets;
            }
            if (in.read() != -1) {
                throw new IOException("Unexpected trailing checkpoint data");
            }
        }
    }

    private void save(Path checkpoint) throws IOException {
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(checkpoint)))) {
            out.writeInt(CHECKPOINT_FORMAT);
            out.writeInt(active.size());
            for (Map.Entry<String, BasicFlow> item : active.entrySet()) {
                BasicFlow flow = item.getValue();
                Pending trace = pending.get(flow);
                out.writeUTF(item.getKey());
                out.write(flow.getSrc());
                out.write(flow.getDst());
                out.writeShort(flow.getSrcPort());
                out.writeShort(flow.getDstPort());
                out.writeInt(trace.captures.size());
                out.writeInt(trace.packets.size());
                for (String source : trace.captures) {
                    out.writeUTF(source);
                }
                for (BasicPacketInfo packet : trace.packets) {
                    writePacket(out, packet);
                }
            }
        }
    }

    private static void writePacket(DataOutputStream out, BasicPacketInfo p) throws IOException {
        out.write(p.getSrc());
        out.write(p.getDst());
        out.writeShort(p.getSrcPort());
        out.writeShort(p.getDstPort());
        out.writeByte(p.getProtocol());
        out.writeLong(p.getTimeStamp());
        out.writeLong(p.getPayloadBytes());
        out.writeLong(p.getHeaderBytes());
        out.writeInt(p.getTCPWindow());
        int flags = (p.hasFlagFIN() ? 1 : 0) | (p.hasFlagSYN() ? 2 : 0) | (p.hasFlagRST() ? 4 : 0)
                    | (p.hasFlagPSH() ? 8 : 0) | (p.hasFlagACK() ? 16 : 0) | (p.hasFlagURG() ? 32 : 0)
                    | (p.hasFlagECE() ? 64 : 0) | (p.hasFlagCWR() ? 128 : 0);
        out.writeByte(flags);
    }

    private BasicPacketInfo readPacket(DataInputStream in) throws IOException {
        BasicPacketInfo p = new BasicPacketInfo(in.readNBytes(4), in.readNBytes(4), in.readUnsignedShort(),
                                                in.readUnsignedShort(), in.readUnsignedByte(), in.readLong(), ids);
        p.setPayloadBytes(in.readLong());
        p.setHeaderBytes(in.readLong());
        p.setTCPWindow(in.readInt());
        int flags = in.readUnsignedByte();
        p.setFlagFIN((flags & 1) != 0);
        p.setFlagSYN((flags & 2) != 0);
        p.setFlagRST((flags & 4) != 0);
        p.setFlagPSH((flags & 8) != 0);
        p.setFlagACK((flags & 16) != 0);
        p.setFlagURG((flags & 32) != 0);
        p.setFlagECE((flags & 64) != 0);
        p.setFlagCWR((flags & 128) != 0);
        return p;
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            throw new IllegalArgumentException("CicStateful prior|- next csv watermark-us [pcap...]");
        }
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
        try (PrintWriter csv = new PrintWriter(Files.newBufferedWriter(Paths.get(args[2])))) {
            csv.println(FlowFeature.getHeader() + ",Capture Start Epoch Us,Capture Files");
            CicStateful processor = new CicStateful(csv);
            if (!args[0].equals("-")) {
                processor.restore(Paths.get(args[0]));
            }
            for (int i = 4; i < args.length; i++) {
                processor.extract(Paths.get(args[i]));
            }
            long watermark = Long.parseLong(args[3]);
            if (watermark >= 0) {
                processor.expire(watermark);
            }
            processor.save(Paths.get(args[1]));
            if (csv.checkError()) {
                throw new IOException("Could not write completed flows");
            }
            long nextExpiry = processor.active.values().stream()
                .mapToLong(flow -> flow.getFlowStartTime() + MAX_AGE + 1)
                .min().orElse(0);
            System.out.printf("{\"active_flows\":%d,\"next_expiry_us\":%d}%n", processor.active.size(), nextExpiry);
        }
    }
}
