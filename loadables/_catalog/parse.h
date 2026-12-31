/* SPDX-License-Identifier: MIT */
#define SPEC_COUNT (sizeof specs/sizeof *specs)
static void
parse_options (int argc)
{
    struct bos_longopt options[SPEC_COUNT+1];
    char shorts[3*SPEC_COUNT+4]={0};
    const char *modes[]={NULL,"java","csharp","csharp-resources","tcl"};
    int count=0, k=0;
    for (int i=0;i<(int)SPEC_COUNT;i++) {
        if (!strchr (specs[i].commands,command)) continue;
        int c=specs[i].shortopt;
        if (c && !strchr (shorts,c)) {
            shorts[k++]=c;
            if (specs[i].arg==1) shorts[k++]=':';
        }
        options[count++]=(struct bos_longopt){specs[i].key,specs[i].arg,c?c:BOS_OPT_FIRST+i};
    }
    if (command=='u') strcpy (shorts+k,"d:");
    options[count]=(struct bos_longopt){0};
    bos_getopt_init (&args,po_program,shorts,options,words);
    if (IN (command,"fx")) args.posix=1;
    opt.dirs=grow (NULL,(size_t)argc*sizeof *opt.dirs);
    int c, threshold=0;
    while ((c=bos_getopt_next (&args))!=-1) {
        if (c==BOS_OPT_ERROR) _exit (1);
        if (command=='u' && c=='d') { opt.directory=args.optarg; continue; }
        int i=0;
        while (i<count && options[i].val!=c) i++;
        if (i==count) _exit (1);
        const char *key=options[i].name, *arg=args.optarg;
#define IS(k) EQ (key,k)
        if (IS ("help")) {
            printf ("Usage: %s %s\n%s\n\nOptions:\n",po_program,usage,description);
            for (int j=0;j<count;j++) {
                if (options[j].val<256) printf ("  -%c, ",options[j].val);
                else printf ("      ");
                printf ("--%s%s\n",options[j].name,options[j].has_arg==1?"=VALUE":options[j].has_arg?"[=VALUE]":"");
            }
            _exit (bos_finish_output (0));
        }
        if (IS ("version")) {
            printf ("%s (GNU gettext-tools) 0.23.1\n",po_program);
            _exit (bos_finish_output (0));
        }
        if (command=='m' && c=='s') fprintf (stderr,"msgmerge: The option '--sort-output' is deprecated.\n");
        if (command=='g' && grep_option (key,arg,c)) continue;
        if (IS ("directory")) opt.dirs[opt.ndirs++]=arg;
        else if (IS ("input")) {
            if (opt.input) error_out (1,"at most one input file allowed");
            opt.input=arg;
        }
        else if (IS ("output-file")) opt.output=arg;
        else if (IS ("properties-input")) opt.syntax='P';
        else if (IS ("stringtable-input")) opt.syntax=STRINGS;
        else if (IS ("properties-output")) opt.layout=PROP;
        else if (IS ("stringtable-output")) opt.layout=TABLE;
        else if (IS ("style")) opt.style=arg;
        else if (IS ("color") || IS ("add-location")) {
            if (IS ("color") && (!arg || EQ (arg,"always") || EQ (arg,"yes"))) opt.color=1;
            else if (IS ("color") && EQ (arg,"html")) opt.html=1;
            else if (IS ("color") && EQ (arg,"auto")) opt.color=2;
            else if (IS ("color") && (EQ (arg,"never") || EQ (arg,"no"))) opt.color=0;
            else if (IS ("add-location") && (!arg || EQ (arg,"full"))) opt.location=2;
            else if (IS ("add-location") && EQ (arg,"file")) opt.location=1;
            else if (IS ("add-location") && EQ (arg,"never")) opt.location=0;
            else {
                fprintf (stderr,"invalid --%s argument: %s\n",key,arg);
                bos_try_help (po_program); _exit (1);
            }
        }
        else if (IS ("no-location")) opt.location=0;
        else if (IS ("no-escape")) opt.escape=0;
        else if (IS ("escape")) opt.escape=1;
        else if (IS ("width")) {
            char *end;
            long w=strtol (arg,&end,10);
            if (end!=arg) opt.width=w<=0 || w>INT_MAX?INT_MAX:w<20?20:w;
        }
        else if (IS ("files-from")) {
            char *s=read_file (arg,0), *p;
            while ((p=strsep (&s,"\n"))) if (*p) unique (&opt.files,p);
        }
        else if (IS ("compendium")) PUSH (opt.compendia,arg);
        else if (IS ("more-than")) { threshold=1; opt.lower=atoi (arg); }
        else if (IS ("less-than")) { threshold=1; opt.upper=atoi (arg); }
        else if (IS ("unique")) { threshold=1; opt.upper=2; opt.lower=0; }
        else if (IS ("repeated")) { opt.lower=1; opt.upper=INT_MAX; }
        else if (IS ("fuzzy")) opt.onlyfuzzy=opt.clearfuzzy=1;
        else if (IS ("obsolete")) opt.onlyold=opt.clearold=1;
        else if (IS ("java") || IS ("csharp") || IS ("csharp-resources") || IS ("tcl")) {
            if (opt.mode && !IS (modes[opt.mode])) error_out (0,"--%s and --%s are mutually exclusive",modes[opt.mode],key);
            for (int j=1;j<=4;j++) if (IS (modes[j])) opt.mode=j;
        }
#define VALUE(k,v) else if (IS (k)) opt.v=arg
        VALUE ("locale",locale);
        VALUE ("resource",resource);
        VALUE ("lang",lang);
        VALUE ("to-code",code);
        VALUE ("only-file",only);
        VALUE ("ignore-file",ignore);
        VALUE ("backup",backup);
        VALUE ("suffix",ending);
#undef VALUE
#define FLAG(k,v) else if (IS (k)) opt.v=1
        FLAG ("force-po",force);
        FLAG ("indent",indent);
        FLAG ("strict",strict);
        FLAG ("no-wrap",nowrap);
        FLAG ("sort-output",sort);
        FLAG ("sort-by-file",byfile);
        FLAG ("translated",translated);
        FLAG ("untranslated",untranslated);
        FLAG ("only-fuzzy",onlyfuzzy);
        FLAG ("no-fuzzy",nofuzzy);
        FLAG ("only-obsolete",onlyold);
        FLAG ("no-obsolete",noold);
        FLAG ("set-fuzzy",setfuzzy);
        FLAG ("clear-fuzzy",clearfuzzy);
        FLAG ("set-obsolete",setold);
        FLAG ("clear-obsolete",clearold);
        FLAG ("previous",previous);
        FLAG ("clear-previous",clearprev);
        FLAG ("empty",empty);
        FLAG ("use-first",first);
        FLAG ("omit-header",omitheader);
        FLAG ("no-fuzzy-matching",noapprox);
        FLAG ("use-fuzzy",usefuzzy);
        FLAG ("use-untranslated",useempty);
        FLAG ("multi-domain",multi);
        FLAG ("update",update);
        FLAG ("for-msgfmt",compiling);
        FLAG ("quiet",quiet);
        FLAG ("verbose",verbose);
        FLAG ("newline",newline);
        FLAG ("keep-header",keep);
        FLAG ("no-translator",automatic);
#undef FLAG
#undef IS
    }
    int n=args.noperands;
    if (opt.sort && opt.byfile) error_out (0,"--sort-output and --sort-by-file are mutually exclusive");
    if (IN (command,"cm")) {
        if (!n) error_out (1,"no input files given");
        if (n!=2) error_out (1,"exactly 2 input files required");
        if (opt.update && opt.output) error_out (0,"--update and --output-file are mutually exclusive");
        if (opt.update && opt.compiling) error_out (0,"--update and --for-msgfmt are mutually exclusive");
        if (!opt.update && (opt.backup || opt.ending))
            error_out (1,"--%s is only valid with --update",opt.backup?"backup":"suffix");
    } else if (IN (command,"fx")) {
        if (!n) error_out (0,"missing %s name",command=='f'?"command":"filter");
    } else if (IN (command,"it")) {
        if (n) error_out (0,"too many arguments");
    } else if (IN (command,"bdu")) {
        for (int i=0;i<n;i++) {
            if (command=='u') PUSH (opt.files,args.operands[i]);
            else unique (&opt.files,args.operands[i]);
        }
        if (command=='d' && opt.files.n<2) error_out (1,"at least two files must be specified");
        if (command=='d' && !threshold) opt.lower=1;
        if (opt.lower>=opt.upper || opt.upper<=1)
            error_out (0,"impossible selection criteria specified (%d < n < %d)",opt.lower,opt.upper);
        if (!opt.files.n && command=='u') PUSH (opt.files,"-");
    } else {
        if (command=='e' && !n) error_out (1,"no input file given");
        if (n>1) error_out (1,command=='e'?"exactly one input file required":"at most one input file allowed");
        if (n) opt.input=args.operands[0];
    }
    if (command=='u') {
        if (opt.mode && opt.mode!=3 && n) error_out (0,"--%s and explicit file names are mutually exclusive",modes[opt.mode]);
        if (!opt.mode && (opt.resource || opt.locale)) error_out (1,"--%s is only valid with --java or --csharp",opt.resource?"resource":"locale");
        if ((opt.mode==2 || opt.mode==4) && !opt.locale)
            error_out (1,"--%s requires a \"-l locale\" specification",opt.mode==2?"csharp":"tcl");
        if ((opt.mode==2 || opt.mode==4) && !opt.directory)
            error_out (1,"--%s requires a \"-d directory\" specification",opt.mode==2?"csharp":"tcl");
        if (opt.mode==1) error_out (0,"Java virtual machine not found, try setting $JAVA");
        if (opt.mode==2 || opt.mode==3) error_out (0,"C# virtual machine not found, try installing mono or dotnet");
    }
}
