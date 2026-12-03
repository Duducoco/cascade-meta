`include "tb_defines.v"
`define PRECOV_E603_DDR `SUB_MAIN.u_subsys_axi2sram

module precov_e603_monitor;
  int max_cycles;
  int cycles = 0;
  bit trace_m_traps;

  initial begin
    trace_m_traps = $test$plusargs("precov_trace_m_traps");
    if (trace_m_traps)
      $display("PRECOV_M_TRAP_TRACE");
    if (!$value$plusargs("precov_max_cycles=%d", max_cycles) || max_cycles <= 0)
      $fatal(1, "Missing positive +precov_max_cycles");
  end

  always @(posedge `EXU.clk) begin
    if (trace_m_traps && `PRECOV_E603_DDR.rst_n && `EXU.cmt_cause_ena)
      $display("PRECOV_M_TRAP %016h", `EXU.cmt_cause);
  end

  always @(posedge `PRECOV_E603_DDR.clk) begin
    if (`PRECOV_E603_DDR.rst_n) begin
      cycles <= cycles + 1;
      if (cycles >= max_cycles)
        $fatal(1, "PreCov cycle limit reached");
      if (`PRECOV_E603_DDR.icb_cmd_valid && `PRECOV_E603_DDR.icb_cmd_ready &&
          !`PRECOV_E603_DDR.icb_cmd_read) begin
        case (`PRECOV_E603_DDR.icb_cmd_addr)
          32'h800ff000: begin
            if (`PRECOV_E603_DDR.icb_cmd_wmask !== 8'hff ||
                $isunknown(`PRECOV_E603_DDR.icb_cmd_wdata))
              $fatal(1, "Invalid PreCov register dump write");
            $display("PRECOV_DUMP %016h", `PRECOV_E603_DDR.icb_cmd_wdata);
          end
          32'h800ff008: begin
            if (`PRECOV_E603_DDR.icb_cmd_wmask !== 8'hff)
              $fatal(1, "Invalid PreCov floating-point dump write");
            $display("PRECOV_FP_DUMP %016h", `PRECOV_E603_DDR.icb_cmd_wdata);
          end
          32'h800ff010: begin
            if (`PRECOV_E603_DDR.icb_cmd_wmask !== 8'hff ||
                `PRECOV_E603_DDR.icb_cmd_wdata !== 64'b0)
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

`undef PRECOV_E603_DDR
