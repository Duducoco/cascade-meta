`define PRECOV_C910_SRAM tb.x_soc.x_axi_slave128

module precov_c910_monitor;
  int max_cycles;
  int cycles = 0;

  initial begin
    if (!$value$plusargs("precov_max_cycles=%d", max_cycles) || max_cycles <= 0)
      $fatal(1, "Missing positive +precov_max_cycles");
  end

  always @(posedge `PRECOV_C910_SRAM.pll_core_cpuclk) begin
    if (tb.rst_b && $time > 200) begin
      cycles <= cycles + 1;
      if (cycles >= max_cycles)
        $fatal(1, "PreCov cycle limit reached");
      if (`PRECOV_C910_SRAM.wvalid_s0 && `PRECOV_C910_SRAM.wready_s0) begin
        case ({`PRECOV_C910_SRAM.mem_addr[39:4], 4'b0})
          40'h000007ff00: begin
            case (`PRECOV_C910_SRAM.wstrb_s0)
              16'h00ff: begin
                if ($isunknown(`PRECOV_C910_SRAM.wdata_s0[63:0]))
                  $fatal(1, "Invalid PreCov integer dump value");
                $display("PRECOV_DUMP %016h", `PRECOV_C910_SRAM.wdata_s0[63:0]);
              end
              16'hff00: $display("PRECOV_FP_DUMP %016h", `PRECOV_C910_SRAM.wdata_s0[127:64]);
              default: $fatal(1, "Invalid PreCov register dump strobe");
            endcase
          end
          40'h000007ff10: begin
            if (`PRECOV_C910_SRAM.wstrb_s0 !== 16'h00ff ||
                `PRECOV_C910_SRAM.wdata_s0[63:0] !== 64'b0)
              $fatal(1, "Invalid PreCov stop write");
            $display("PRECOV_STOP");
            $finish;
          end
          default: begin
          end
        endcase
      end
    end
  end
endmodule

`undef PRECOV_C910_SRAM
