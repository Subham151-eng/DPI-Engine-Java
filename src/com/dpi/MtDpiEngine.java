package com.dpi;

import com.dpi.mt.DpiEngine;
import com.dpi.rules.RuleManager;

public class MtDpiEngine {
    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        RuleManager ruleManager = new RuleManager();
        int numLbs = 2;
        int numFps = 4;

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--block-app") && i + 1 < args.length) {
                ruleManager.blockApp(args[++i]);
            } else if (arg.equals("--block-ip") && i + 1 < args.length) {
                ruleManager.blockIp(args[++i]);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                ruleManager.blockDomain(args[++i]);
            } else if (arg.equals("--lbs") && i + 1 < args.length) {
                numLbs = Integer.parseInt(args[++i]);
            } else if (arg.equals("--fps") && i + 1 < args.length) {
                numFps = Integer.parseInt(args[++i]);
            } else {
                System.err.println("Unknown or invalid argument: " + arg);
                printUsage();
                System.exit(1);
            }
        }

        DpiEngine engine = new DpiEngine(numLbs, numFps);
        if (engine.configure(inputFile, outputFile, ruleManager)) {
            engine.run();
            engine.printReport();
        } else {
            System.err.println("Failed to configure DPI Engine");
            System.exit(1);
        }
    }

    private static void printUsage() {
        System.out.println("Usage: java com.dpi.MtDpiEngine <input.pcap> <output.pcap> [options]");
        System.out.println("Options:");
        System.out.println("  --block-app <app>       Block specified application");
        System.out.println("  --block-ip <ip>         Block specified source IP address");
        System.out.println("  --block-domain <dom>    Block domain names matching substring");
        System.out.println("  --lbs <count>           Number of Load Balancer threads (default: 2)");
        System.out.println("  --fps <count>           Number of Fast Path threads (default: 4)");
    }
}
