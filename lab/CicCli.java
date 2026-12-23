import cic.cs.unb.ca.jnetpcap.*;
import org.jnetpcap.PcapClosedException;
import java.nio.file.*;
import java.io.*;
import java.util.*;

/** Offline-only adapter. Feature/flow computation remains upstream code. */
public class CicCli {
 public static void main(String[] args) throws Exception {
  if(args.length!=2) throw new IllegalArgumentException("CicCli input.pcap output.csv");
  TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
  Path out=Paths.get(args[1]);
  if(Files.exists(out)) throw new IllegalArgumentException("Output exists; choose a new output file");
  final PrintWriter writer=new PrintWriter(Files.newBufferedWriter(out));
  writer.println(FlowFeature.getHeader()+",Capture Start Epoch Us");
  FlowGenerator gen=new FlowGenerator(true,120000000L,5000000L);
  gen.addFlowListener(flow -> {writer.println(flow.dumpFlowBasedFeaturesEx()+","+flow.getFlowStartTime());});
  PacketReader reader=new PacketReader(args[0],true,false);long total=0,valid=0;
  while(true){
   try {BasicPacketInfo p=reader.nextPacket();total++;if(p!=null){gen.addPacket(p);valid++;}}
   catch(PcapClosedException done){break;}
  }
  writer.flush();
  // Read the in-process active-flow map to retain exact microsecond epoch.
  // The upstream EOF >1-packet rule and all feature computations are kept.
  java.lang.reflect.Field field=FlowGenerator.class.getDeclaredField("currentFlows");field.setAccessible(true);
  Map<?,?> active=(Map<?,?>)field.get(gen);
  for(Object value:active.values()){
   BasicFlow flow=(BasicFlow)value;
   if(flow.packetCount()>1)writer.println(flow.dumpFlowBasedFeaturesEx()+","+flow.getFlowStartTime());
  }
  writer.close();System.out.println("{\"packets\":"+total+",\"valid_ipv4_tcp_udp\":"+valid+",\"output\":\""+out+"\"}");
 }
}
