module PreCovRocketDriver;
  bit clock, reset;
  wire success;
  TestHarness harness(.clock(clock), .reset(reset), .io_success(success));

  localparam STOP_ADDR = 31'h60000000;
  localparam REG_DUMP_ADDR = 31'h60000008;
  localparam FP_REG_DUMP_ADDR = 31'h60000010;
  longint unsigned max_cycles = 1000000;
  logic [30:0] address_queue[$];
  logic [7:0] strobe_queue[$];
  logic [63:0] data_queue[$];
  logic [30:0] address;
  logic [63:0] data;

  initial begin
    string image;
    int words;
    if (!$value$plusargs("rocket_image=%s", image) ||
        !$value$plusargs("rocket_words=%d", words) || words <= 0 || words > 33554432)
      $fatal(1, "Invalid Rocket ELF preload arguments");
    #1;
    $readmemh(image, harness.mem.srams.mem_ext.Memory, 0, words - 1);
  end

  initial begin
    void'($value$plusargs("max-cycles=%d", max_cycles));
    for (longint unsigned cycle = 0; cycle < max_cycles; cycle++) begin
      reset = cycle < 4 ? cycle[0] : cycle < 14;
      #1;
      clock = 0;
      #4;
      clock = cycle >= 4;
      #5;
    end
    $fatal(1, "Cycle limit exceeded");
  end

  always @(posedge clock) begin
    if (!reset) begin
      if (harness._ldut_mmio_axi4_0_aw_valid && harness._mmio_mem_io_axi4_0_aw_ready) begin
        if (harness._ldut_mmio_axi4_0_aw_bits_len != 0)
          $fatal(1, "Unexpected AXI burst on the MMIO port");
        address_queue.push_back(harness._ldut_mmio_axi4_0_aw_bits_addr);
      end
      if (harness._ldut_mmio_axi4_0_w_valid && harness._mmio_mem_io_axi4_0_w_ready) begin
        if (!harness._ldut_mmio_axi4_0_w_bits_last)
          $fatal(1, "Unexpected AXI burst on the MMIO port");
        strobe_queue.push_back(harness._ldut_mmio_axi4_0_w_bits_strb);
        data_queue.push_back(harness._ldut_mmio_axi4_0_w_bits_data);
      end
      if (address_queue.size() != 0 && data_queue.size() != 0) begin
        logic [7:0] strobe;
        address = address_queue.pop_front();
        strobe = strobe_queue.pop_front();
        data = data_queue.pop_front();
        if (address == REG_DUMP_ADDR || address == FP_REG_DUMP_ADDR || address == STOP_ADDR) begin
          if (strobe != 8'hff) $fatal(1, "Expected full RV64 MMIO write");
          if (address == REG_DUMP_ADDR) begin
            $display("PRECOV_DUMP %016h", data);
          end else if (address == FP_REG_DUMP_ADDR) begin
            $display("PRECOV_FP_DUMP %016h", data);
          end else begin
            if (data !== 64'h0) $fatal(1, "Nonzero stop status %h", data);
            $display("PRECOV_STOP");
            $finish;
          end
        end
      end
    end
  end
endmodule
